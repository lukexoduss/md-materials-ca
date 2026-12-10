## Chapter 1 Synthesis: Triage: From Artifact to Hypothesis

This sheet mixes the four units so you practise choosing the move, not just recalling the unit. Try each problem before you open its answer. All timeboxes are [Inference] starting values, to be replaced by your own logged averages.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Raw artifact"] --> B["Decode to bytes first"]
  B --> C{"Readable after decoding?"}
  C -->|"yes, no key used"| D["Encoding: public recipe, no secret"]
  D -->|"inner layer, repeat"| B
  C -->|"no"| E["Classify by what reverses or verifies it"]
  C -->|"3 layers, nothing readable"| R
  E --> F["Encryption: key needed to read"]
  E --> G["Hash: fixed size, nothing to reverse"]
  E --> H["Tag or signature: key needed to produce"]
  B --> M["Measure bytes: length, repeats, profile"]
  M --> I["Supports / rules out / undecided row for each"]
  S["Read source: grep pass, then ledger"] --> L["Public, hidden, attacker-controlled, leaked"]
  F --> T["Triage card"]
  G --> T
  H --> T
  I --> T
  L --> T
  T --> P["Hypothesis = primitive + misuse class"]
  P --> K["Kill test: outcome differs by hypothesis"]
  K -->|"confirmed"| X["Work the misuse"]
  K -->|"contradicted or timebox expired"| R["Rewrite the card, do not debug code first"]
  R --> T
  G -.->|"trying to reverse a fixed-size value"| R
```

How to read the map:

- **Decode before you measure.** Every path starts with bytes, and an encoding layer sends you back to the top.
- **Two evidence streams feed one card.** Measurements (what the ciphertext looks like) and the ledger (what the code lets you touch) merge on the triage card. Neither stream alone gives you a hypothesis.
- **Stop conditions are edges, not failures.** Three empty decode layers, an expired timebox, a contradicted test, or an attempt to reverse a fixed-size value all lead to rewriting the card.

### Side-by-Side Discrimination Table

| Confusable pair | Use A when… | Use B when… | Failure mode if you mix them up |
| --- | --- | --- | --- |
| **Encoding** vs **Encryption** | A public recipe (alphabet, base) turns it readable with no key | Readable data needs a key you do not have | Calling base64 "encrypted" because it looks like gibberish, then hunting for a key that does not exist |
| **Hash** vs **Tag/Signature** | Fixed-size value you can recompute from candidate input and compare | Only a key holder can produce a valid value | Trying to forge a "tag" that is really an unkeyed hash, or trying to reverse a digest |
| **Hash** vs **Encryption** | Output is fixed-size and nothing is recoverable (information discarded) | Output grows with input and the key reverses it | Spending the timebox trying to "decrypt" a digest |
| **Necessary** vs **Sufficient** (length) | Length divisible by the block size means raw block output is *possible* | A repeated aligned chunk is real evidence (chance $2^{-128}$) | Reading "32 bytes" as "AES" because the number is round |
| **Zero repeats** vs **Repeats** | Zero repeats in a short sample: undecided | Repeats at an aligned boundary: strong support | Saying "no repeats, so not ECB" |
| **Observed profile** vs **Expected profile** | Compare counts to $\binom{n}{2}/256$ for your $n$ | Raw "looks skewed" impression | Calling noise skew in short samples, or missing skew caused by repeated chunks |
| **Hex characters** vs **Bytes** | Measure bytes after decoding | Hex text is only the transport | Doubling every length and shifting every block boundary |
| **Public** vs **Hidden** (ledger) | Visible to the attacker, whether or not it matters | Not visible unless something prints it | Treating a derived-from-secret value as public, or a banner as evidence |
| **Primitive** vs **Misuse class** | Names the building block (XOR, AES) | Names how this challenge breaks it | Writing "AES" on the card and calling it a hypothesis |
| **Kill the guess** vs **Kill the hypothesis** | One-guess test eliminates that guess only | Systematic check eliminates every variant in a small space | Declaring "not single-byte XOR" after trying one key |

### Interleaved Practice Set

> [!question] **Problem 1: The round number**  
> A challenge gives you this artifact: a 64-character hex string with no other files. A teammate says, "64 characters, divisible by 16, so it's AES block output." Fill in the three measurement rows (supports / rules out / undecided) and say what goes on your triage card. Include what *else* a 32-byte value could be.

> [!check]- Answer & Why  
> **Decode first.** 64 hex characters are 32 **bytes**. Measuring hex characters instead of bytes is the first error trap.
>
| Measurement | Verdict | Why |
| --- | --- | --- |
| Length (32 bytes) | Undecided | Divisible by 16 is necessary for raw block output, not sufficient. A fixed-size digest of 32 bytes fits just as well. |
| Repeated aligned chunks | Undecided | Only two 16-byte blocks, so one comparison. Zero repeats says nothing in a short sample. |
| Byte profile | Undecided | The random expectation is $\binom{32}{2}/256 = 496/256 \approx 1.9$ equal pairs. With that few bytes, nothing stands out. |
>
> All three rows are undecided, so the card gets two labelled hypotheses, (AES, raw blocks) and (hash, digest), and no conclusion. Go get evidence the measurements cannot give: read the source (it4 → ledger) or look for a candidate input you can re-hash. A round number is not a primitive.

> [!question] **Problem 2: Do the arithmetic before the script**  
> You have a 40-byte ciphertext and no repeated aligned chunks. `pairs.py` reports **3** equal-byte pairs. A teammate says, "Three pairs is skewed, so this isn't random. Write ECB on the card." Do the check in the order the procedure requires, and decide what the card says.

> [!check]- Answer & Why  
> Compute the expectation **before** reading the script's output: $\binom{40}{2}/256 = 780/256 \approx 3.05$. Three observed pairs is almost exactly what random bytes give, so the profile is **not skewed relative to its expectation**. (Quoting the chance bound, not just "looks skewed", is what makes this checkable.)
>
> The repeated-chunk check came back empty, but that is not evidence against ECB in a sample this short. The honest card says the measurements are **undecided** and nothing here supports an (AES, ECB) hypothesis. Next move: read the source for evidence statistics cannot supply. Writing "ECB" would be filling the card from a hunch.

> [!question] **Problem 3: The banner and the code**  
> A challenge banner says "secure channel using Diffie–Hellman." The source has these relevant lines: a `key = open('key.bin','rb').read()`, a fixed message string, a loop XORing the message against `itertools.cycle(key)`, and `print(out.hex())`. There is no `input()` anywhere. Fill the sentence template and the ledger rows, then write the triage card's H1, H2, kill test, and stop condition.

> [!check]- Answer & Why  
> **Ignore the banner and read the code.** Banners are not evidence.
>
> **Ledger:** public = the printed hex ciphertext (and its length); hidden = `key.bin`; attacker-controlled = nothing; leaks = the ciphertext and its size. An empty attacker-controlled column suggests **no live oracle**. This is a pure file artifact, so what leaks is its own contents and size.
>
> **Template:** "I choose *nothing*; the server mixes the fixed message with hidden *key.bin*; I see *the ciphertext hex*." The blank for "I choose" stays empty, which is fine here because it tells you this is a file puzzle, not an oracle.
>
> **Card:**
>
> - **H1:** (XOR, single-byte key reused across the message).
> - **H2:** (XOR, short repeating multi-byte key).
> - **Kill test:** try all 256 single-byte keys and look for readable text. This is a systematic check of a small space, so it kills H1 completely, not just one guess. If nothing is readable, H1 is dead and H2 is live.
> - **Stop condition:** timebox 10 minutes. If the test contradicts H1, rewrite the card before touching any code. A non-match on the flag-format check is not an error signal, since it may be an intermediate result.

> [!question] **Problem 4: The thing you can't reverse**  
> An artifact has a readable message and, beside it, a 32-byte value the challenge calls "the tag." You have spent 12 minutes writing a script to "decrypt" the 32-byte value. Where did the process go wrong, and what is the correct classification test?

> [!check]- Answer & Why  
> **What went wrong:** you tried to reverse a fixed-size value, which is a listed stop trigger. A fixed-size output means information was discarded, so there is nothing to invert. Also, 12 minutes is past the 10-minute timebox. You should have stopped, re-triaged, and rewritten the card.
>
> **Correct test:** classify by what is needed to *verify or produce* it, not by how it looks. Re-hash the message with a candidate hash and compare.
>
> - **Match:** it is an unkeyed hash. Anyone can recompute it after changing the message, so it gives no authenticity.
> - **No match:** this kills only that guess (for example one hash function, one input form). It does not prove a key is involved. A keyed tag is a live hypothesis, and then "key required to produce → forgery blocked" is the edge to remember.
>
> Either way the value stays labelled *hypothesis* until the test confirms it.

### Novel Transfer Challenge

> [!question] **The "signed" cookie**  
> A web challenge sets this cookie and says "the cookie is signed, so you can't make yourself an admin":
>
> `dXNlcj1ndWVzdCZyb2xlPXVzZXI=.<64 hex characters>`
>
> You also have the server's Python source. Without writing any exploit, produce a triage card plan: (1) what you do with each half of the cookie and what each half is, (2) H1 and H2 as (primitive, misuse class) pairs, (3) a kill test whose outcome differs between them, (4) what you grep for in the source and what the ledger rows would be, and (5) your stop conditions.

> [!check]- Answer & Why  
> **1. Each half.**
>
> - **Left of the dot:** decode it first because it is cheap. It is base64, so a public recipe turns it into the readable text `user=guest&role=user` with no key. That makes it an **encoding**, not encryption. It looked like gibberish, but gibberish is not evidence of encryption. The value you want to edit, `role`, is fully public and editable.
> - **Right of the dot:** 64 hex characters are 32 bytes, a fixed size. Fixed-size output means information was discarded, so do not try to reverse it. Classify it by what is needed to *produce* it.
>
> **2. Hypotheses.**
>
> - **H1:** (hash, unkeyed digest of the payload). Anyone can recompute it after editing the payload, so "signed" is only a label.
> - **H2:** (authenticity tag, keyed). Only the key holder can produce a valid value, so editing the payload breaks it unless you have the key.
>
> **3. Kill test.** Re-hash the decoded payload and compare with the 32 bytes. Try the two cheap input variants, the decoded text and the base64 text as sent. A match confirms H1. No match kills only those guesses, not every unkeyed variant, so H1 is not airtight dead. It only moves H2 up.
>
> **4. Source grep and ledger.** Grep for randomness, secret or key file reads, `input`/cookie parsing, print/response messages, and library calls (hash or MAC functions). If a library call is under suspicion, run a published test vector first, then check its arguments.
>
| Item | Column |
| --- | --- |
| Cookie (payload and value) | Public, attacker-controlled |
| Any secret or key the code uses | Hidden (visibility decides, not importance) |
| Accept/reject message, response size | Leaks (outputs get rows too) |
>
> Template: "I choose *the cookie*; the server mixes it with hidden *key (if any)*; I see *accepted or rejected*." If you cannot fill all three blanks, re-triage. Ignore any banner claim and trust the code.
>
> **5. Stop conditions.** Timebox 10 minutes. Stop and rewrite the card if the test is contradicted, if you find yourself trying to reverse the 32-byte value, or if three decode layers give nothing readable. Debug the library only after checking what feeds it. A contradicted test sends you to the card, not to the code.
