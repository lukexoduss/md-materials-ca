## Reading Challenge Source as an Attacker

### Advance Organizer

**Goal.** Given the source file of a crypto challenge, produce a one-page **ledger** in about 15 minutes. The ledger sorts every value in the script into four kinds and ends with one sentence describing what you can do to the script. You do this before you try to attack anything.

**Two refreshers.**

- From *Encoding, Encryption, Hash, Signature* (ch01.it01): encoding is undone without a key, encryption only with the key, and a hash is a one-way fingerprint.
- From *Driving an Oracle* (ch00.it08): an oracle is a function you call by sending input and reading the reply, and you keep count of your queries.

**Three terms, each shown on real code before it is defined in the abstract.**

| Term | Plain meaning |
| --- | --- |
| **Secret value** | Something the program knows that never appears in any output, shipped file, or constant in the source you hold. |
| **Attacker-controlled input** | Anything *you* choose: typed at a prompt, sent over a socket, passed in a file you upload. |
| **Observable leak** | Anything printed or shipped that was computed from a secret. Its length and its accept/reject message count too. |

Everything the attacker can read, such as constants in the file, printed lines, and shipped output files, is a **public value**.

**When this applies.** The challenge ships a generator or server script. If you only have a ciphertext, a capture file, or an image, there is no source to read, so use the artifact triage from earlier units.

**Timebox for a novice.** 2 minutes for the grep pass, 8 minutes for the ledger, 5 minutes for one experiment. Stop and re-triage if the clock hits 15 minutes with no row in either the *attacker-controlled* or the *leak* column. A script with neither is not an attack surface. Go back to the challenge text and the shipped files. Also stop if you have spent more than 5 minutes on a helper function that never touches a ledger value. Skip it.

---

> [!question] Entry Prediction  
> The artifact is `echo.py` from BCACTF 2024 "Talk to Echo" (retired; details in the next section). Its banner says it uses Diffie–Hellman key exchange. A banner is just the author's claim. Ignore it.
>
> The relevant lines are shown with the helper arithmetic left out:
>
> 
>
```python
priv = randint(1, n - 1)                                   # line 37
...
    x = int(input("x: "))                                  # line 64
    y = int(input("y: "))                                  # line 65
    ...
    print(enc(b"Hey there! Thanks for talking to me :)", K))  # line 69
```
>
> `K` is computed from `priv` and your point `(x, y)` by a helper called `mul`. A *point* here is just a pair of whole numbers.
>
> Predict three things.
>
> 1. If you send the *same* point twice in one run, will the two replies be equal?
> 2. If you start the script fresh three times and send the same point each time, will the three replies be equal?
> 3. A teammate says "the bug must be inside the AES call, let's stare at it." Which lines would you look at first instead?

> [!check]- Answer & Why
>
> 1. **Equal.** `priv` is drawn once, at line 37, when the script starts. Inside the loop, `K` and the key are pure functions of `priv` and your input.
> 2. **Different.** Each fresh start draws a new `priv`, so the same input produces a different reply.
> 3. Look at the places a value *enters* the encryption: where randomness is drawn (lines 37 and 42), where your input enters (64–65), and what gets printed (58, 62, 69). The library call only transforms what it is handed.
>
> The evidence from my own runs is in the next section.

---

### Conceptual Why + Worked Example

**Why a ledger works.** Every attack on a script has the same shape:

1. You choose an input.
2. The script mixes it with something hidden.
3. You see a result.

If any of the three is absent, there is nothing to work with in the source. A library call such as `AES.new(...)` or `SHA256.new()` is a fixed transformation. It cannot decide where its key came from, who chose its input, or what gets printed afterwards. Those decisions live in the surrounding code, so that is where you read.

```mermaid
flowchart LR
  subgraph HID["Hidden: secret, or derived from a secret"]
    priv["priv = randint(1, n-1) (line 37)"]
    K["K = mul(priv, rA)"]
    k["k = first 16 bytes of SHA256 of K's x-coordinate"]
  end
  subgraph ATT["Attacker-controlled"]
    rA["rA = (x, y) typed at lines 64-65"]
  end
  subgraph PUB["Public: printed or constant"]
    pub["pub: printed every round (line 62)"]
    leak["reply (line 69): AES of a known message under k"]
  end
  priv --> pub
  priv --> K
  rA --> K
  K --> k
  k --> leak
```

#### Step 0: Provenance and environment

- **Artifact:** BCACTF 2024 "Talk to Echo", `ctfs/BCACTF/2024/crypto/Talk_to_Echo/echo.py`. The competition is over and the file is in the public archive `sajjadium/ctf-archives`. I read it at commit `5bc289a4` (2026-11-29).
- **Missing file:** `flag.txt` is not in the archive. The runs below use a local placeholder, `PLACEHOLDER-not-the-real-flag`. It is not a flag, and it only makes the script runnable.
- **Observed on:** an Ubuntu 24.04.5 LTS container with Python 3.12.3 and pycryptodome 4.7.0, installed with pip. Your pinned Debian lab image is the intended target. The commands use only Python and pycryptodome, so I expect the same behavior there, but record your own versions.
- **Python version:** line 58 reuses double quotes inside an f-string, which needs Python 3.12 or newer. On an older Python the file will not even start. That is a language-version problem, not a crypto observation.
- **Cost:** everything is free software. No hardware or licensed tools are needed.

```bash
# Observed in: Ubuntu 24.04.5 container, git sparse checkout of the two CTF folders I used
git clone --depth 1 --filter=blob:none --sparse https://github.com/sajjadium/ctf-archives.git
cd ctf-archives && git sparse-checkout set ctfs/BCACTF ctfs/AmateursCTF
# narrowing to one folder is the same command with a deeper path
```

#### Step 1: grep pass before reading any logic

**Trigger:** the file is 73 lines, and about 40 of them are helper arithmetic (`add`, `mul`). **Rejected:** reading top to bottom, which spends your timebox on code that never decides what is secret.

**Do instead:** list the lines where values are *born* (randomness, files), *enter* (input) and *leave* (print), plus the library calls.

```bash
# Observed in: Ubuntu 24.04.5, GNU grep, Python 3.12.3 present
grep -nE "randint|urandom|input\(|print\(|open\(|SHA256|AES\.new" echo.py
```

```text
1:from random import randint
3:from Crypto.Hash import SHA256
37:priv = randint(1, n - 1)
42:        r = randint(1, n - 1)
48:    h = SHA256.new()
51:    cipher = AES.new(k, AES.MODE_ECB)
56:print("Hi! I'm Echo!")
57:print("Just a second, I just received a message... give me a bit as I read it...")
58:print(f"*mumbles* {enc(open("flag.txt", "rb").read())} *mumbles* ah interesting")
60:    print("Talk to me! Let's use Diffie-Hellman Key Exchange to stay secure.")
61:    print("Here is my public key:")
62:    print(pub)
63:    print("Please send me a point.")
64:    x = int(input("x: "))
65:    y = int(input("y: "))
69:    print(enc(b"Hey there! Thanks for talking to me :)", K))
70:    h = input("Want to speak again? (y/n)")
```

Reading the output:

- **Randomness.** There are two sources, `priv` (line 37) and `r` (line 42). Both come from Python's `random` module, which its own documentation says is not for security use. I log that and do not chase it, because nothing here shows it is exploitable.
- **Input.** Lines 64–65 take your point. Line 70 only controls whether the loop repeats.
- **Query budget.** The loop is `while True`, so the source shows no cap on queries. A server could still enforce one from outside, and the source cannot tell us.
- **Library calls.** Lines 48 and 51 sit in the middle of the script. They are fed variables built elsewhere, which is why the flaw cannot be *in* them.

#### Step 2: the ledger

| Value | Born | Class | Why |
| --- | --- | --- | --- |
| flag contents | `open("flag.txt")`, line 58 | **secret** | Never printed in the clear. Only its encryption is. |
| `a, b, n, G`, the message string | constants in the source | **public** | You hold the file. |
| `priv` | line 37 | **secret** | Only `pub` is printed. |
| `pub` | line 38, derived from `priv` | **public** | Printed every round (line 62). |
| `r` | line 42 | **secret** | Used only for the flag's encryption, then dropped. |
| `K`, key `k` | derived | **hidden** | Computed from a secret and never printed. |
| `rA = (x, y)` | typed, lines 64–65 | **attacker-controlled** | You choose both numbers. |
| flag's encryption, printed once at line 58 | derived from `r` and `pub` | **leak #1** | Printed. |
| reply to each point | line 69 | **leak #2** | Encryption of a *known* message under a key that depends on `priv` and *your* input. |
| ciphertext lengths | outputs | **leak (length)** | Public by being visible. Padding rules arrive in a later chapter. |

**Attack-surface sentence:** "I choose a point. The server mixes it with the hidden number `priv`, hashes the result into a 16-byte key, encrypts a message I already know, and shows me the ciphertext, as often as I like." Treating the reply as an oracle (ch00.it08), the source gives no query budget.

#### Step 3: test the ledger with one experiment

The ledger makes a checkable claim. If I send the public point `G`, then `K = priv·G = pub`, and `pub` is printed. So I should be able to rebuild the key from *public values only* and decrypt the reply.

> [!question] Prediction before running  
> `check_ledger.py` starts the script, sends `G`, takes the printed `pub`, derives `k` the way line 50 does, and decrypts the reply. What do you expect it to print if the ledger is right? What if it is wrong?

> [!check]- Answer & Why  
> If the ledger is right, it prints the known message from line 69, because a correct ledger lets public values rebuild the key. If it prints garbage or raises an error, the ledger is wrong somewhere. You would re-read how `K` or `k` is derived before going further.
>
> Observed output:
>
> 
>
```text
b'Hey there! Thanks for talking to me :)'
```

```python
# check_ledger.py -- Observed in: Ubuntu 24.04.5, Python 3.12.3, pycryptodome 4.7.0
import ast, re, subprocess
from Crypto.Hash import SHA256
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
feed = f"{G[0]}\n{G[1]}\nn\n"
out = subprocess.run(["python3", "echo.py"], input=feed, capture_output=True, text=True).stdout
pub = ast.literal_eval(re.search(r"public key:\n(\(.*\))", out).group(1))
reply = ast.literal_eval(re.search(r"x: y: (b['\"].*)", out).group(1))
k = SHA256.new(str(pub[0]).encode()).digest()[:16]      # key rebuilt from PUBLIC values only
print(unpad(AES.new(k, AES.MODE_ECB).decrypt(reply), 16))
```

The Entry Prediction runs, observed with the same setup:

```bash
GX=48439561293906451759052585252797914202762949526041747995844080717082404635286
GY=36134250956749795798585127919587881956611106672985015071877198253568414405109
printf "$GX\n$GY\ny\n$GX\n$GY\nn\n" | python3 echo.py   # same point twice, one run
```

- Both replies in that run were byte-for-byte identical, which matches prediction 1.
- Three separate starts gave `pub` x-coordinates beginning `789721694227`, `517020826991` and `827915142012`, and three different reply prefixes. That matches prediction 2.

#### Step 4: kill the wrong hypothesis

**Wrong hypothesis H0:** "The weakness is inside the AES or SHA-256 call."

**Evidence against it, in order of cost:**

1. Both library calls match published test vectors. This takes seconds.

   

   ```bash
   # Observed in: Ubuntu 24.04.5, Python 3.12.3, pycryptodome 4.7.0 (hashlib is in the standard library)
   python3 -c "import hashlib; print(hashlib.sha256(b'abc').hexdigest())"
   # ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
   python3 -c "from Crypto.Cipher import AES; print(AES.new(bytes(range(16)), AES.MODE_ECB).encrypt(bytes.fromhex('00112233445566778899aabbccddeeff')).hex())"
   # 69c4e0d86a7b0430d8cdb78070b4c55a
   ```

   The first is the standard SHA-256 test input `abc`. The second is the AES-128 example from FIPS-197, which I recalled and then confirmed by running it.
2. Step 3 rebuilt the server's key using only library calls and public values. The library did exactly what it documents.
3. Your input reaches the library only after passing through the helper arithmetic, and the only guard is `assert rA != (0, 0)`. Nothing in the source checks the point in any other way.

**Conclusion.** The weakness is more likely in what feeds the library than in the library. This is not a proof about all libraries. It is enough to stop looking there for the first 15 minutes. **[Inference]** The unchecked point is where the flaw lives. Later chapters teach how to confirm that, and this unit does not solve the challenge.

---

### Faded Example

**Artifact:** BCACTF 2023 "Many Time Pad", `ctfs/BCACTF/2023/crypto/Many_Time_Pad/` in the same archive. It is retired and ships the script plus both output files.

```python
from Crypto.Util.number import *
secret_key = open("secret_key.txt", "rb").read()

def enc(bstr):
    return long_to_bytes(bytes_to_long(bstr) ^ bytes_to_long(secret_key))

# gotta encode my grocery list
groceries = b"I need to buy 15 eggs, 1.7 kiloliters of milk, 11000 candles, 12 cans of asbestos-free cereal, and 0.7 watermelons."
out = open("grocery-list.out", "wb")
out.write(enc(groceries))
out.close()

# gotta encode my flag
out = open("many-time-pad.out", "wb")
out.write(enc(open("flag.txt", "rb").read()))
out.close()
```

**Observed facts**, from Python 3.12.3 and `wc -c` in the same container:

- `len(groceries)` is 115 bytes.
- `grocery-list.out` and `many-time-pad.out` are each 148 bytes.

**Done for you.**

- *Where the key originates:* `secret_key.txt` is read from a file, once, on line 2. The script contains no generator at all, so the origin question becomes "where is it *used*?" It is used twice, in two `enc` calls.
- *Secret:* `secret_key` and the contents of `flag.txt`.

> [!question] Your turn  
> (a) Classify `groceries` and the two `.out` files.  
> (b) Is there any attacker-controlled input?  
> (c) Write the attack-surface sentence.  
> (d) The plaintext is 115 bytes, but the output is 148. XOR of two integers is as long as the longer one (when its top byte is nonzero). What does 148 tell you about `secret_key`, and what does the flag output's 148 tell you about the flag?

> [!check]- Answer & Why  
> (a) `groceries` is **public**, since it is a constant in the source. Both `.out` files are **leaks**, shipped to you.
>
> (b) **None.** There is no `input()` and no socket. Your only action is reading two files, and that is a valid result. It means the leak column does all the work.
>
> (c) "The same hidden value was combined with two different messages, one of which I know, and both results are handed to me."
>
> (d) The output equals the key's length only if the key is the longer operand. So `secret_key` is exactly 148 bytes, because a 115-byte plaintext cannot make a 148-byte result from a shorter key. The flag output is also 148 bytes, so the flag is at most 148 bytes. Also, the top 148 − 115 = 33 bytes of the plaintext integer are zero, and XOR with zero changes nothing. So the first 33 bytes of `grocery-list.out` are literally the first 33 bytes of the secret key.
>
> The lesson is that lengths count as outputs.

---

### Boundary Conditions & Failure Modes

| Situation | What goes wrong | Do instead |
| --- | --- | --- |
| Archive is missing secret files (`flag.txt`, `secret_key.txt`) | Local runs use a stand-in, so the outputs differ from the real ciphertext | Use placeholders only to test your ledger. Real data is in the shipped output files. |
| You mark a constant in the source as secret | You waste time "recovering" something you already hold | Public means visible to you, not unimportant. |
| You skip lengths and accept/reject messages | Leaks hiding in outputs go unrecorded | Add a row for each distinct reply, error, and size. |
| You read every helper function | The timebox is gone before the ledger exists | A helper matters only when it consumes a ledger value. Skip it until then. |
| Retired challenge, remote server offline | Nothing to query live | Run the local copy and say so. Rate limits and timeouts that live outside the source stay marked *unknown*. |
| You stare at `random` | You chase a weakness nothing demonstrates | Log it and move on unless a ledger row ties it to a leak. |
| The script has no input and no leak | No oracle exists in the source | Stop and re-triage: read the challenge text and shipped files. |

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem A (unassisted, timebox 10 minutes)  
> **Artifact:** AmateursCTF 2024 "decryption-as-a-service" (retired, same archive). Its README says "Hi, please do not decrypt the flag. Or anything else, for that matter..."
>
> 
>
```python
#!/usr/local/bin/python3

from Crypto.Util.number import *
from math import isqrt

flag = bytes_to_long(open('flag.txt', 'rb').read())
p, q = getPrime(1024), getPrime(1024)
N = p * q
e = getPrime(64)
d = pow(e, -1, N - p - q + 1)

encrypted_flag = pow(flag, e, N)
print(f"{encrypted_flag = }")

try:
    for i in range(10):
        c = int(input("message? "))
        if isqrt(N) < c < N:
            if c == encrypted_flag or c == (N - encrypted_flag):
                print("sorry, that looks like the flag")
                continue
            print(hex(pow(c, d, N))[2:])
        else:
            print("please pick a number which I can (easily) check does not look like the flag.")
except:
    exit()
print("ok bye")
```
>
> Build the ledger: secret, public, attacker-controlled, and every observable leak. Include the query budget, and the state of `N` and `e`. Write the attack-surface sentence. Then state which line a teammate would wrongly blame ("the flaw is in `pow`"), and what kills that idea.

> [!check]- Answer & Why
>
> - **Secret:** `flag`, `p`, `q`, `d`, and also `N` and `e`. Only `encrypted_flag` is printed, so unlike Echo you are not handed the public numbers.
> - **Public:** `encrypted_flag` (printed once), the source, and the rule that you get 10 queries (the `for` loop is the budget).
> - **Attacker-controlled:** the integer `c`, subject to the guard `isqrt(N) < c < N`, and the refusal when `c` equals `encrypted_flag` or `N − encrypted_flag`.
> - **Leaks:** the hex of `pow(c, d, N)` for an accepted `c`, **and** which of the three messages you get. Accepted-versus-rejected tells you whether `c` falls between `isqrt(N)` and `N`, which is a yes/no fact about a hidden number. A malformed input hits the bare `except` and ends the session.
> - **Origin of randomness:** `getPrime` with default arguments. I did not check its default source here, so look it up in the pycryptodome docs **[Unverified]**.
>
> **Attack-surface sentence:** "I choose up to 10 numbers. The server raises each to a hidden power modulo a hidden number and shows me the result, refusing a few specific inputs."
>
> **Wrong hypothesis:** `pow` is the flaw. `pow(c, d, N)` is plain modular exponentiation, and the interesting design is the *guard* around which `c` you may send. The ledger shows the attacker-controlled column is filtered, which is where to look.

> [!question] Problem B (transfer)  
> **Artifact:** AmateursCTF 2023 "OwO time pad" (retired). The script and its output `out.txt` are shipped:
>
> 
>
```python
import os
import random
from Crypto.Util.strxor import strxor
from math import gcd

with open('secret.txt', 'rb') as f:
    plaintext = f.read()
    keylength = len(plaintext)
    while gcd(keylength, len(plaintext)) > 1:
        keylength = random.randint(10, 100)
    key = os.urandom(keylength)
    key = key * len(plaintext)
    plaintext = plaintext * keylength
    ciphertext = strxor(plaintext, key)
    with open('out.txt', 'w') as g:
        g.write(ciphertext.hex())
```
>
> 1. Build the ledger. Note that two different randomness sources appear.
> 2. `out.txt` is **1,228,608** hex characters (`wc -c`). Write $L$ for the plaintext length in bytes and $k$ for `keylength`. Using only the script and that file size, what do you learn about $L$ and $k$?

> [!check]- Answer & Why
>
> 1. **Secret:** `secret.txt` contents, `keylength`, and the key bytes. **Public:** the source and `out.txt`. **Attacker-controlled:** none. **Leak:** the ciphertext and its length. The two sources are `random.randint` for `keylength` and `os.urandom` for the key bytes, so tag them separately.
> 2. After the loop, `plaintext` becomes `plaintext * keylength`, which has $L \cdot k$ bytes. The key becomes `key * len(plaintext)`, also $k \cdot L$ bytes, and the XOR needs the two lengths equal. So the ciphertext has $L \cdot k$ bytes. The hex string is twice that, so $1{,}228{,}608 / 2 = 614{,}304 = L \cdot k$.
>
>    The loop exits only when $\gcd(k, L) = 1$ and $10 \le k \le 100$. A brute-force search over $k$ from 10 to 100 for divisors of 614,304 with $\gcd(k, L) = 1$ gave two candidates:
>
>    
>
   ```text
   # Observed in: Ubuntu 24.04.5, Python 3.12.3
   [(32, 19197), (79, 7776)]      # (k, L) pairs
   ```
>
>    A "secret" parameter has been narrowed to two options by the file size alone. **Timebox:** 10 minutes.

---

### Retention Anchors

**Decision triggers**

- Source in hand: run the grep pass first, for randomness, file reads, input, print, and library calls. Then fill the ledger.
- Sentence template: "I choose ___; the server mixes it with hidden ___; I see ___." If you cannot fill all three blanks, re-triage.
- Library call under suspicion: run a published test vector, then move your attention to its arguments.

**Invariants**

- Public and hidden are decided by visibility, not importance.
- A value derived from a secret stays hidden unless something prints it.
- Lengths and reply messages are outputs and get ledger rows.
- A ledger with an empty attacker-controlled or leak column may mean no live oracle. A pure file artifact can still leak through its own contents and size.

**Error traps**

- Believing a banner ("uses Diffie–Hellman") instead of reading the code.
- Treating a placeholder-driven local run as the real data.
- Spending the timebox on helper arithmetic.
- Chasing `random` without evidence.
- Debugging the library before checking what feeds it.

*Next:* ch01.it04 turns this ledger into a triage card.
