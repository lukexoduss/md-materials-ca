## Chapter 0 Synthesis: Production Floor: Code, Bytes and Arithmetic You Can Write Cold

This chapter built one habit in eight forms: **write down what you expect, run it in a recorded environment, and treat any mismatch as evidence.** The units move from a pinned lab, through byte loops, scoring, wraparound, XOR and big integers, to counting and oracles. In every unit the failure was silent: a `None`, a truncated `zip`, a wrong byte order, a partial `recv`.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["it01 Pinned lab and predict-then-run<br/>recipe + version record"] -->|"makes every result reproducible"| B["it02 Byte loops<br/>bytes to int, accumulator, return"]
    B -->|"paired-byte loop (zip)"| E["it05 XOR as solvable equation<br/>P xor K = C"]
    B -->|"loop over 256 candidates"| C["it03 Count, score, rank<br/>average score, read the top 3"]
    B -->|"remainder operation"| D["it04 Wraparound arithmetic<br/>mod 256 for bytes, mod 26 for letters"]
    D -->|"adding the inverse leads to self-inverse"| E
    E -->|"one-byte key means 256 candidates"| C
    B -->|"bytes are columns of base 256"| F["it06 Bytes as one large number<br/>order and length travel with the number"]
    D -->|"N % 256**j keeps last j bytes"| F
    F -->|"bit length gives N = 2**b"| G["it07 Counting before computing<br/>expected trials = (N+1)/2"]
    C -->|"measured rate r feeds the estimate"| G
    G -->|"decides: brute force, or re-triage"| H["it08 Driving an oracle<br/>client, stub, delimiter, query budget"]
    E -->|"attack logic being driven"| H
    A -->|"transcript: Python version plus exact commands"| H
```

**Reading the map:**

- **Foundation:** it01 sits under everything. A result you cannot reproduce in the pinned image is not a result.
- **Arithmetic spine:** it02 → it04 → it05 → it06. Each unit reuses the previous one: a loop, then a remainder, then an operation that undoes itself, then the same bytes read as columns of one number.
- **Decision layer:** it03 and it07 are the two gates. Scoring tells you which candidate is right, and counting tells you whether searching is allowed at all.
- **Delivery:** it08 is where everything meets a live service. Framing, budgets and stubs are about getting the earlier ideas to run against bytes you do not control.

### Side-by-Side Discrimination Table

| Confusable pair | Reach for A when… | Reach for B when… | Failure mode of mixing them up |
| --- | --- | --- | --- |
| **`bytes` vs `str`** | You have text to display or compare as text (`'...'`). | You have raw data from hex, a socket or a file (`b'...'`). | Comparing encoded text with decoded bytes. Output that looks the same but isn't. |
| **Indexing vs slicing a `bytes`** | You want one value to do arithmetic on (`b[i]` gives `int`). | You want a sub-buffer to keep as bytes (`b[i:j]` gives `bytes`). | Appending an `int` to a `bytes` accumulator raises an error. Treating a slice as a number gives nonsense. |
| **Mod 26 vs mod 256** | The data is letters, and non-letters pass through. | The data is raw bytes. | The wrong $N$ gives non-printable bytes (the `0x83` case). Letters and bytes need different wrap points. |
| **Add-and-undo vs XOR** | Addition mod $N$: undo by adding $N-k$. | XOR: undo by XORing the same operand again. | Using subtract logic on XOR or XOR logic on addition. Multiplying by 2 mod 256 cannot be undone at all. |
| **Known-plaintext recovery vs scoring** | You know part of the plaintext: $K = C \oplus P$, with the guess covering all $m$ key bytes. | You only know the plaintext is *like* English: run all 256 keys, score, sort. | Scoring when a crib exists wastes effort. A crib shorter than the key leaves bytes unknown. |
| **Sum vs average score; printable vs high score** | Average the table lookups, then read the top 3. | (Never use sum or "looks printable".) | Sum favours long candidates. A printable wrong answer can outrank the right one. A tie within about 10% means re-triage. |
| **Big-endian vs little-endian, with or without length** | Pass `"big"` and the original length when the artifact says so. | Little-endian only when the source explicitly says so. | A wrong order gives a different, plausible number. A short length raises `OverflowError`. A long length silently pads zeros. |
| **Label vs real key space** | $N = 2^b$ when the secret was chosen uniformly from $b$ bits. | A pool or seed defines $N$ (a pool of 32,767 values means $N = 32{,}767$ however long the key looks). | Calling a key "128-bit" when it came from a small pool, or brute forcing one that really is $2^{128}$. |
| **One `recv` vs loop until delimiter** | Loop until the delimiter or length prefix appears, keeping the leftover. | (A single `recv` is never a message.) | Truncated replies (4 of 9 bytes). A discarded leftover corrupts the *next* reply. No timeout means a hang. |
| **Stub vs remote oracle** | Stub: you chose the secret, so you can assert the answer. | Remote: only after the same `query` interface passes on the stub. | Attack code that knows which side it is on. Stub budgets looser than the service's limit. |
| **Tag pin vs digest pin** | Digest pin for a lab image that must not move. | A moving tag such as `FROM something:label` only for throwaway work. | "It ran once" is not "it runs anywhere". The lab drifts and old transcripts stop reproducing. |

### Interleaved Practice Set

> [!question]  
> **Problem 1: The silent `None` (it01 · it02 · it05).**  
> You write `xor_fixed(a_hex, b_hex)` from a blank file. You decode both strings, loop over the paired bytes building `out = b""`, and print the result. The terminal shows `None`.  
> The inputs are `"1a2b3c"` and `"ff00ff"`.  
> (a) Write your prediction row *before* running: the hex output and the `repr` of the bytes. (b) Name the bug and the accumulator rule it breaks. (c) The second string is accidentally `"ff00"`. What does a `zip`-based loop return, and what one line prevents this?

> [!check]- Answer & Why  
> **(a)** Per position: `0x1a ^ 0xff = 0xe5`, `0x2b ^ 0x00 = 0x2b`, `0x3c ^ 0xff = 0xc3`. The hex is `e52bc3` and the bytes repr is `b'\xe5+\xc3'`, because `0x2b` is the character `+`. Write this down first. If the run disagrees, mark it as a surprise and write a one-sentence hypothesis before the next command.  
> **(b)** The function has no `return`, so Python returns `None`. The rule is: name the accumulator, start it at the right type, and `return` it.  
> **(c)** `zip` stops at the shorter input, so you silently get 2 bytes, `e52b`, with no error. Add `assert len(a) == len(b)` after decoding and before the loop.  
> **Why:** it02 gives the loop and its traps, it05 gives the equal-length precondition, and it01 gives the predict-then-run discipline that catches the mismatch.

> [!question]  
> **Problem 2: Which attack is this? (it03 · it04 · it05).**  
> Two challenges arrive.
>
> - **A:** the flag reads `slfrFWI{wkh_dqvzhu}`, and the format is `picoCTF{...}`.
> - **B:** the ciphertext is `1d 04 0e ...` (hex), the plaintext is known to start with `pic`, and a single repeated key byte was used with XOR.  
>   For each, state the technique, the key or shift, and the evidence that confirms it. Then say why you would not run the 256-key scoring loop on either.

> [!check]- Answer & Why  
> **A (wraparound, mod 26):** the seven prefix differences are all +3 (`p→s`, `i→l`, `c→f`, `o→r`, `C→F`, `T→W`, `F→I`), and `{` passes through unchanged. Both are the detection clues. The additive inverse is $26 - 3 = 23$, so shifting back by 3 gives `picoCTF{the_answer}`.  
> **B (XOR equation):** $K = C \oplus P$. `0x1d ^ 0x70 = 0x6d`. Confirm on the other bytes: `0x04 ^ 0x6d = 0x69` (`i`) and `0x0e ^ 0x6d = 0x63` (`c`). The crib covers the whole one-byte key, so one byte is enough.  
> **Why no scoring:** in both cases a known-plaintext crib hands you the key directly. Scoring is for when you only know the text is *like* English. The failure signals also differ. For A, stop if the differences are not all equal or no shift from 0 to 25 gives the prefix. For B, a wrong guess shows up as junk output, which is useful evidence rather than a failure.

> [!question]  
> **Problem 3: Numbers, length and time (it06 · it07).**  
> A challenge hides a 5-byte key. You parse it as a big-endian integer with `int.from_bytes`.  
> (a) What is $N$ if the key was chosen uniformly, and what is the average brute-force time at a measured $r = 1{,}000{,}000$ tries/s? Your timebox is 1 hour. What do you decide?  
> (b) The author reveals the key came from a 16-bit seed. Recompute.  
> (c) The key's first byte is `0x00`. You convert the integer back with `to_bytes(4, "big")`. What goes wrong, and what happens with `to_bytes(6, "big")`?

> [!check]- Answer & Why  
> **(a)** $N = 2^{40} = 1{,}099{,}511{,}627{,}776$. Expected trials are $(N+1)/2 \approx 5.5\times10^{11}$. At $r$, $t_{\text{avg}} \approx N/(2r) \approx 549{,}756$ s, about **6.4 days**. That is far beyond the 1-hour timebox, so you re-triage instead of optimising the loop. Look for how the key was *chosen*, or for another weakness.  
> **(b)** $N = 65{,}536$. Expected trials are $32{,}768.5$, so about **0.033 s**. The length of the key was a label. The pool or seed sets the real $N$ (the CVE-2008-0166 trap).  
> **(c)** The leading zero byte contributes $0\cdot256^4$, so it vanished from the integer. `to_bytes(4, ...)` cannot hold the remaining value of 5 bytes' worth of columns, so it raises `OverflowError` (if the remaining value needs more than 4 bytes) or drops the zero byte's slot, depending on the value. In either case you lost the length. `to_bytes(6, "big")` does *not* raise. It silently pads a zero on the left and gives a 6-byte key, which is wrong. The round trip is exact only with the original length (5) and the original order.  
> **Why:** the bit length of the number feeds counting. The zero-byte and length rules from it06 explain why the integer alone is not the artifact.

> [!question]  
> **Problem 4: The oracle that works on the stub (it08 · it01 · it02).**  
> Your attack passes against your local stub. Against the live service, the first `recv(4096)` returns 4 bytes of an expected 9-byte reply (8 hex characters plus `\n`), and later replies come back corrupted. The service documents a limit of 500 queries.  
> (a) Diagnose both symptoms. (b) Describe the client and stub design that fixes them. (c) What must be in your transcript so the run counts as reproducible?

> [!check]- Answer & Why  
> **(a)** A stream has no message boundaries, so one `recv` is not one reply. The corruption comes from discarding the bytes that arrived after the delimiter, which belong to the *next* reply. The stub hid both bugs because it returned the whole reply in one call.  
> **(b)** Build a client class with a `query` method and a stub with the *same* `query` interface, and give the attack function an oracle object so it never knows which side it is on. In `query`, loop on `recv` until the delimiter appears, keep any leftover buffer, and set a timeout so a framing error becomes an exception rather than a hang. Count every call in one place and stop at or below the documented 500. If the data is raw bytes that may contain `\n`, use a length prefix or hex-encode instead. Give the stub a chunked mode so it can reproduce partial replies.  
> **(c)** Record the Python version and the exact commands, and run it in the pinned lab image. Output you did not observe stays blank.  
> **Why:** it08 supplies framing and budgets, it02 supplies the loop-with-accumulator pattern for the buffer, and it01 makes the transcript trustworthy.

### Novel Transfer Challenge

> [!question]  
> **The ticket service (synthesis across it02, it03, it05, it06, it07).**  
> A "ticket" service returns its token as hex. The token is the plaintext XORed with a **repeating 3-byte key**. You observe, from one reply:
>
> `13872a6df7256bf8`
>
> The documentation says every ticket plaintext starts with the ASCII text `ID=`.
>
> (a) Recover the key. What property of the crib makes this work, and what would go wrong with only `ID`?  
> (b) Decrypt the token.  
> (c) Without ever computing the key, show how to recover position 3 of the plaintext from position 0 using one XOR of ciphertext bytes.  
> (d) Suppose there was no crib at all and the key were uniformly random over 3 bytes. How many keys, and what average time at 1,000,000 tries/s?  
> (e) Express the recovered key as one integer, big-endian, and state the length you must pass to `to_bytes` to get it back.

> [!check]- Answer & Why  
> **(a)** Key bytes are $K = C \oplus P$ at aligned positions: `0x13 ^ 0x49 = 0x5a`, `0x87 ^ 0x44 = 0xc3`, `0x2a ^ 0x3d = 0x17`. The key is `5a c3 17`. The crib has exactly 3 bytes, which covers all $m = 3$ aligned key bytes. With only `ID` you would recover 2 of the 3 key bytes and still be stuck on the third. Check the buffers are equal length before XORing.  
> **(b)** Repeat the key: `5a c3 17 5a c3 17 5a c3`. Decrypting every byte gives `49 44 3d 37 34 32 31 3b`, which is `ID=7421;`. Readable output confirms the guess. Junk would have been evidence of a wrong crib.  
> **(c)** Positions 0 and 3 share key byte `0x5a`, so it cancels: $C_0 \oplus C_3 = P_0 \oplus P_3$. Here `0x13 ^ 0x6d = 0x7e`, and $P_3 = 0x7e \oplus P_0 = 0x7e \oplus 0x49 = 0x37$, which is `7`. This works only between positions 3 apart. Neighbouring positions do not cancel.  
> **(d)** $N = 2^{24} = 16{,}777{,}216$ keys. Expected trials are $(N+1)/2 = 8{,}388{,}608.5$, so about **8.4 s** at $r = 10^6$/s. That is well inside any timebox, so brute force with scoring is allowed. It would also be unnecessary here because of the crib.  
> **(e)** $0x5ac317 = 90\cdot65536 + 195\cdot256 + 23 = 5{,}948{,}183$. The top byte `0x5a` uses 7 bits, so the number has 23 bits and needs $\lceil 23/8\rceil = 3$ bytes. Pass `3` and `"big"`. If the key had started with `0x00`, the integer would lose that byte, which is why the length must travel with the number.  
> **Why:** this is the chapter in one pass: loops and equal lengths (it02), the XOR equation and cancellation (it05), the decision between crib and scoring (it03), the integer view and its length rule (it06), and counting to decide feasibility (it07). A clean run also needs the pinned lab record from it01, and any live version of this service would need the client discipline from it08.
