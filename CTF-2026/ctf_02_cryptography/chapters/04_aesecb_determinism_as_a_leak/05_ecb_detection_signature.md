## ECB Detection Signature

> [!note] Lab provenance (read once)
>
> - **Artifacts:** [Cryptopals](https://cryptopals.com/sets/2/challenges/13) challenges 8, 12 and 13. They are a public practice set, not a live competition.
> - **What was run:** a local rebuild of the challenge 13 format, plus two lab-built controls.
> - **Where it was run:** Ubuntu 24.04.5, which is Debian-derived but **not** the course's pinned Debian image. Re-run it there and record your versions.
> - **What was not run:** the challenge 8 data file could not be downloaded, and the challenge 12 attack was not executed. No output is claimed for either.

### Advance Organizer

You already have two Electronic Codebook (ECB) attacks:

- **Byte-at-a-time suffix recovery:** you shift an unknown suffix across a block boundary and learn it one byte at a time with a dictionary.
- **Cut-and-paste forgery:** you rearrange whole ciphertext blocks so that they decrypt to a message the server never issued.

You also have the **triage card:** write down the primitive, the misuse, the kill test (the cheapest test that could prove you wrong) and the timebox.

This unit covers the decision between them, using two new ideas:

| New term | Plain meaning |
| --- | --- |
| **ECB artifact tell** | Something you can observe that counts as evidence for ECB |
| **Recovery versus forgery selection** | Choosing between *learning* hidden bytes and *making the server accept* a message you assembled |

**Timebox for a novice: 60 minutes.**

| Minutes | Action | Stop and re-triage if |
| --- | --- | --- |
| 0–5 | List what you control and what you can see | You cannot send input or read any ciphertext, and have no static sample to inspect |
| 5–15 | Chosen-input probe | Identical chosen blocks do not repeat, after one check that your input arrived intact |
| 15–20 | Select recovery or forgery | Neither set of requirements is met |
| 20–60 | Implement the selected attack | Minute 60 arrives without a verified intermediate result |

### Entry Prediction

> [!question] Commit before reading on  
> Two services each return a **48-byte** token for the email `foo@bar.com`. Neither token contains a repeated 16-byte block. One service uses ECB and the other does not.
>
> What would you send to tell them apart, and what would you expect to see? Write it down.

> [!check]- Answer & Why  
> Send a long run of one byte, such as 48 copies of `A`. Under ECB, at least two whole blocks of your run are identical plaintext, so two ciphertext blocks are identical. The 48-byte length and the lack of repeats in the normal token decide nothing.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: challenge 13's token

Challenge 13 turns an email into a profile string, then encrypts it with AES in ECB mode. For `foo@bar.com` the string is:

```text
email=foo@bar.com&uid=10&role=user
```

It is 34 bytes long. PKCS#7 padding brings it to 48 bytes, which is three blocks. All three differ, so looking at this one token tells you nothing about the mode.

Now replace the email with 48 copies of `A`.

#### Representational: where the bytes land

| Block | Plaintext (16 bytes) | Note |
| --- | --- | --- |
| 0 | `email=AAAAAAAAAA` | 6 fixed bytes + 10 of yours |
| 1 | `AAAAAAAAAAAAAAAA` | all yours |
| 2 | `AAAAAAAAAAAAAAAA` | **same as block 1** |
| 3 | `AAAAAA&uid=10&ro` | 6 of yours + fixed text |
| 4 | `le=user` + 9 padding bytes | each padding byte is `0x09` |

ECB encrypts every block separately with the same key. Blocks 1 and 2 go in identical, so they come out identical.

#### Abstract: the invariant

For plaintext blocks $P_i$ and ciphertext blocks $C_i$ under one ECB key:

$$
P_i = P_j \iff C_i = C_j
$$

The reverse direction holds because a block cipher is a keyed permutation: two different inputs cannot give the same output.

The probe uses this by **forcing** $P_i = P_j$. You then only have to look for $C_i = C_j$.

### Worked Example: Run the Probe, Then Select

#### The script

It uses the library for the AES primitive and mode only. The padding, probe and block comparison are written out.

The two controls are deliberately unusual. They pad the plaintext and then encrypt it with a **stream mode** (a generated keystream XORed onto the data), so their lengths look exactly like ECB's:

- `ctl-fresh` uses a new counter block for every message.
- `ctl-static` reuses one counter block.

Save this as `ecb_triage.py`:

```python
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = os.urandom(16)
STATIC = os.urandom(16)

def pad(data):
    n = 16 - len(data) % 16
    return data + bytes([n]) * n

def profile_for(email):                      # Cryptopals 13 format
    clean = email.replace(b"&", b"").replace(b"=", b"")
    return b"email=" + clean + b"&uid=10&role=user"

def run(mode, email):
    e = Cipher(algorithms.AES(KEY), mode).encryptor()
    return e.update(pad(profile_for(email))) + e.finalize()

ORACLES = {
    "c13-ecb":     lambda m: run(modes.ECB(), m),
    "ctl-fresh":   lambda m: run(modes.CTR(os.urandom(16)), m),
    "ctl-static":  lambda m: run(modes.CTR(STATIC), m),
}

def repeats(ct):
    blocks = [ct[i:i+16] for i in range(0, len(ct), 16)]
    return len(blocks) - len(set(blocks))

def first_repeat(oracle, fill):
    for n in range(32, 49):
        if repeats(oracle(fill * n)):
            return n
    return None

for name, oracle in ORACLES.items():
    normal = oracle(b"foo@bar.com")
    probe = oracle(b"A" * 48)
    print(f"{name:10} len={len(normal)} passive_repeats={repeats(normal)} "
          f"same_twice={normal == oracle(b'foo@bar.com')} "
          f"probe_len={len(probe)} probe_repeats={repeats(probe)} "
          f"first_n(A,B)={first_repeat(oracle, b'A')},{first_repeat(oracle, b'B')}")

print(profile_for(b"foo@bar.com&role=admin").decode())
```

#### Run it

> [!question] Predict, then run  
> For each of the three services, predict `same_twice` and `probe_repeats`.

> [!check]- Answer & Why
>
| Service | `same_twice` | `probe_repeats` | Why |
| --- | --- | --- | --- |
| `c13-ecb` | True | 1 | Same input gives same blocks; blocks 1 and 2 match |
| `ctl-fresh` | False | 0 | The keystream changes with each message |
| `ctl-static` | True | 0 | The keystream repeats across messages, but differs from block to block within one message |

```bash
# Observed on: Ubuntu 24.04.5 (not the pinned Debian image)
# Packages: python3 3.12.3-0ubuntu2.1, python3-cryptography 41.0.7-4ubuntu0.4
# Debian setup: apt-get install python3 python3-cryptography
# Record yours: dpkg-query -W python3 python3-cryptography
/usr/bin/python3.12 -I ecb_triage.py     # on Debian: python3 -I ecb_triage.py
```

Observed output:

```text
c13-ecb    len=48 passive_repeats=0 same_twice=True probe_len=80 probe_repeats=1 first_n(A,B)=42,42
ctl-fresh  len=48 passive_repeats=0 same_twice=False probe_len=80 probe_repeats=0 first_n(A,B)=None,None
ctl-static len=48 passive_repeats=0 same_twice=True probe_len=80 probe_repeats=0 first_n(A,B)=None,None
email=foo@bar.comroleadmin&uid=10&role=user
```

The keys are random, but the printed values depend only on lengths and equality patterns.

#### Read the evidence

| Observation | Decision it supports | What it does **not** show |
| --- | --- | --- |
| `len=48` for all three | Nothing about the mode | That any of them is ECB |
| `passive_repeats=0` | Nothing | That ECB is absent |
| `same_twice=True` | Output is repeatable | ECB, since `ctl-static` does this too |
| `probe_repeats=1` | Strong evidence of ECB | Which attack to use |
| `first_n=42` | Locates where your input starts | What the fixed text says |

**Locating your input.** The first repeat needed 42 bytes. Of those, 32 form two whole blocks, so $42 - 32 = 10$ bytes were used to finish the first block. Your input therefore starts at position $16 - 10 = 6$ within it, which is the length of `email=`.

In general, for a first repeat at length $n$, the position is $(16 - (n - 32)) \bmod 16$.

Two filler bytes (`A` and `B`) are used because a neighbouring fixed byte that happens to equal your filler would shift the count.

#### Select the attack

```mermaid
flowchart TD
    A["Chosen-input probe: 48 identical bytes"] --> B{"Repeated 16-byte block?"}
    B -- "No" --> C{"Did the input arrive intact?"}
    C -- "Yes" --> X["Leave ECB: re-triage"]
    C -- "No or unsure" --> F["Fix transport, probe once more"]
    F --> A
    B -- "Yes" --> D{"What must you achieve?"}
    D -- "Learn hidden bytes" --> E{"Your input sits before the secret and you see the ciphertext?"}
    D -- "Make the server accept a state" --> G{"Server decrypts your edited token, acts on it, and you can make the needed blocks?"}
    E -- "Yes" --> R["Suffix recovery"]
    E -- "No" --> X
    G -- "Yes" --> S["Block splicing (forgery)"]
    G -- "No" --> X
```

Apply it to challenge 13:

| Question | Answer from the artifacts | Consequence |
| --- | --- | --- |
| What is the goal? | A profile with `role=admin` | You need the server to accept a state |
| Can you just type it in? | No: the last output line shows `&` and `=` were removed | Direct injection is rejected |
| Is there a hidden suffix? | No: `&uid=10&role=user` is known format | Suffix recovery is rejected, as it would reveal nothing needed |
| Are tokens accepted back? | Yes: the challenge decrypts and parses them | Splicing has somewhere to land |
| Can you control block positions? | Yes: email length moves the text | You can build the needed blocks |

**Selection: block splicing.** Next, work out the two email lengths as in your cut-and-paste unit: one isolates a block beginning `admin`, the other makes a block end exactly at `role=`.

If a real target rejects every rearranged token, suspect an authenticity tag and re-triage.

**Triage card**

- **Primitive:** AES (stated by the challenge; 16-byte blocks alone would not prove AES)
- **Misuse:** ECB mode, with ciphertext accepted back without an authenticity tag
- **Kill test:** 48 identical bytes produce no repeated block
- **Timebox:** 60 minutes

### First-Principles Mechanism & Misconceptions

#### Why 48 bytes

You may not know where your input starts. In the worst case, 15 of your bytes are spent finishing a partly filled block. You then need 32 more for two whole identical blocks:

$$
15 + 32 = 47
$$

So 48 identical bytes are enough at any starting position, **provided they reach the cipher unchanged and next to each other**.

#### Boundary conditions

| Situation | Effect | Check |
| --- | --- | --- |
| Input is truncated (cut short) | Too few bytes for two blocks | Does output length grow by about what you added? |
| Input is escaped or encoded first | Your bytes become a different pattern | Try a plain letter that needs no escaping |
| Unknown data is inserted *inside* your run | Alignment or equality breaks | Re-read the format; try a longer run |
| Repeats in ordinary data, no oracle | Evidence of ECB, but weaker context | Could the format itself explain them? |
| No repeats in ordinary data | Inconclusive | The plaintext may have no repeated aligned blocks |

For random-looking 16-byte blocks, the chance that a given pair matches by accident is $2^{-128}$. A repeat is therefore very unlikely to be luck. It could still come from something other than ECB, such as a format that copies ciphertext, which is why the probe ties the repeat to *your* input.

#### Misconception: Predict → Refute → Repair

> [!question] Predict  
> Wrong hypothesis to test: "The token is an exact multiple of 16 bytes, so it is ECB." What result from the probe would kill it?

> [!check]- Answer & Why  
> **No repeated block from 48 identical bytes that arrived intact.**
>
> **Refute:** `ctl-fresh` and `ctl-static` both returned 48 bytes for the normal input and 80 for the probe, exactly like ECB. Both had `probe_repeats=0` and no repeat at any tested length with either filler.
>
> **Repair:** a length that is a multiple of 16 tells you how the output is *sized*, perhaps because of padding. It does not tell you how blocks are *encrypted*. Block-wise determinism is the property to test.

**The failed path in practice:** acting on length alone, you would spend the hour building a 256-entry dictionary against `ctl-static`. Its answers are repeatable, so the code appears to behave sensibly at first. The probe takes minutes and rules this out.

### Contrasting Cases

| Case | What you control | What you see or can submit | Goal | Selection |
| --- | --- | --- | --- | --- |
| [Challenge 8](https://cryptopals.com/sets/1/challenges/8) | Nothing | A static file of hex ciphertexts | Identify the ECB line | **Identify only:** count repeated blocks per line |
| [Challenge 12](https://www.cryptopals.com/sets/2/challenges/12) | Bytes placed before an unknown string | The ciphertext | Learn the string | See the faded step below |
| Challenge 13 | The email field, minus `&` and `=` | Ciphertext out and back in | `role=admin` | **Splicing** |
| Non-example: `ctl-static` | The email field | The ciphertext | Any | **Leave ECB;** examine keystream reuse |

For challenge 8, there is no oracle, so you cannot run the chosen-input probe. Split each line into 16-byte blocks **after hex decoding** and count repeats. Neither attack follows from a static file alone.

#### Faded step

> [!question] Complete the card for challenge 12  
> The service computes AES-128-ECB(your string ‖ unknown string, random key), where ‖ means "joined end to end".
>
> Fill in: (a) kill test, (b) selected attack, (c) the two observations that justify it, (d) why the other attack is rejected, (e) worst-case oracle queries per unknown byte.

> [!check]- Answer & Why
>
> - **(a)** Send 48 identical bytes and require a repeated ciphertext block.
> - **(b)** Byte-at-a-time suffix recovery.
> - **(c)** Your input sits immediately before the unknown string, and you see the ciphertext of both together. This lets you leave exactly one unknown byte at the end of a block.
> - **(d)** The goal is to learn bytes, and the challenge gives no server that accepts an edited token.
> - **(e)** One query for the target block plus up to 256 dictionary queries, so 257.
>
> To practise unaided, save the challenge's encoded string to a file and let your code decode it. Do not decode it by hand first.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> Without looking back: why are 32 identical bytes not always enough to produce a repeated block, and what length is always enough?

> [!check]- Answer & Why  
> If your input starts partway through a block, 32 bytes cover at most one whole block plus two partial ones. Up to 15 bytes may be needed to reach the next boundary, so 47 always suffices. Using 48 is convenient.

> [!question] 2. Discrimination  
> A service gives the same token every time for the same input. Lengths are multiples of 16. A 48-byte run of `A`, confirmed to arrive intact, gives no repeats. What do you conclude and do next?

> [!check]- Answer & Why  
> Reject ECB. Repeatability is not block-wise determinism. A stream mode with a static counter block is one candidate, but these observations do not prove it. Test it: send two equal-length inputs and check whether the XOR of the ciphertexts equals the XOR of the plaintexts at the positions you changed.

> [!question] 3. Novel transfer  
> In a variant of challenge 13, your 11-byte email and your 48-byte email both produce 48-byte tokens, and the probe shows no repeats. Is ECB ruled out?

> [!check]- Answer & Why  
> Not yet. Adding 37 bytes should have made the output grow, so the input probably did not arrive whole, for example because the field is truncated. Find the length limit or another input that reaches the same encryption. If you cannot get 47 or more bytes through, this probe cannot decide; use shorter aligned runs only if you can establish the starting position by another route, or re-triage at the timebox.

> [!question] 4. Selection under change  
> Challenge 13 is altered: the server never accepts tokens back, and it appends an unknown value after your email, inside the same ECB encryption. The goal is to learn that value. Which attack?

> [!check]- Answer & Why  
> Suffix recovery. Forgery has nowhere to land because nothing decrypts your edited token. Your input comes before the unknown value, and you see the result. Account for the 6-byte `email=` prefix when aligning, and note that bytes your input filter removes (`&`, `=`) cannot be placed in dictionary queries through this field. Recovery stops or needs another route where the dictionary requires them.

> [!question] 5. Spiral link  
> Your stream-mode signature used "ciphertext length equals plaintext length". Your ECB detection unit used a repeated-block test. Why would the first tell have failed on `ctl-static`, and which test still worked?

> [!check]- Answer & Why  
> The control padded the plaintext before encrypting, so its ciphertext length no longer matched the profile length. A missing length tell therefore does not exclude a stream mode. The chosen-input repeated-block test still separated it from ECB, because it tests how blocks behave instead of how long the output is.

### Retention Anchors

**Primitives**

- ECB: equal plaintext blocks ⇔ equal ciphertext blocks, under one key.
- Probe: 48 identical bytes, intact, then count repeated blocks.

**Causal edges**

- Independent block encryption → chosen repeats become visible.
- Input before an unknown suffix + visible ciphertext → recovery.
- Edited ciphertext accepted back + buildable blocks → forgery.
- Static file only → identification, not either attack.

**Refuted**

- "A multiple of 16 means ECB." Padded stream-mode controls looked the same.
- "Same input, same output means ECB." `ctl-static` did that too.
- "No repeats in a normal token means not ECB." The challenge 13 token had none.

**Clock**

- 60 minutes in total. Re-triage if identical chosen blocks do not repeat.

**Sources:**

- [Cryptopals challenge 8: Detect AES in ECB mode](https://cryptopals.com/sets/1/challenges/8)
- [Cryptopals challenge 12: Byte-at-a-time ECB decryption (Simple)](https://www.cryptopals.com/sets/2/challenges/12)
- [Cryptopals challenge 13: ECB cut-and-paste](https://cryptopals.com/sets/2/challenges/13)
