## Chapter 3 Synthesis: Stream Modes: Keystream Reuse and Malleability

This chapter has one root idea. CTR turns a block cipher into a keystream generator, and the ciphertext is plaintext XOR keystream. Everything that follows comes from how that keystream is produced and reused. If the same (key, nonce, counter) is used twice, the keystream is the same, so any two ciphertexts share the same XOR mask. That gives you the column attack and crib dragging. If you can feed chosen plaintext through the same mask, or you know the format well enough to compute a delta, you get bit flips. Neither path needs the AES key.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Block cipher: keyed forward call<br/>(it01)"] --> B["Counter block = nonce 8B + counter 8B<br/>(it01)"]
    B --> C["Keystream K = AES(counter 0,1,2,...) joined, cut to length<br/>(it01)"]
    C --> D["C = P XOR K<br/>length-preserving, no padding<br/>(it01, it05)"]
    D --> E{"Nonce reused across messages?"}
    E -- "Yes: same K_j in column j" --> F["Static-nonce tells:<br/>shared prefix, low pairwise-XOR high-bit rate<br/>(it05)"]
    E -- "No reuse, but oracle or known format" --> G["Malleability:<br/>C XOR P is constant per position<br/>(it04)"]
    F --> H{"Many messages, no oracle"}
    H --> I["Column attack:<br/>one single-byte-XOR problem per column<br/>(it02)"]
    I --> J["Thin tail columns: statistics fail<br/>(it02)"]
    J --> K["Crib dragging:<br/>guess G, K = C_i XOR G, check OTHER messages<br/>(it03)"]
    G --> L["Chosen-difference edit:<br/>C' = C XOR (P_old XOR P_new)<br/>or re-encryption oracle<br/>(it04)"]
    I --> M["Recovered: keystream bytes<br/>NOT the AES key"]
    K --> M
    L --> N["Forged ciphertext decrypts to chosen bytes<br/>CTR gives no authentication"]
    D --> O["Flat XOR structure"]
    O --> P["Re-triage: not this path<br/>(it05)"]
```

### Side-by-Side Discrimination Table

|  | **Column attack** (it02) | **Crib dragging** (it03) | **Chosen-difference edit / re-encryption oracle** (it04) |
| --- | --- | --- | --- |
| **Use when** | Many independent ciphertexts, CTR-style mode, same nonce each time | Column attack left a thin or doubtful tail, no way to get more ciphertexts, readable left context | One message plus an oracle that re-encrypts your input at a known offset, or a known fixed format with a one-shot encrypt oracle |
| **What you need** | Many messages, truncated to a common length $L$ | Known or guessed text $G$ and at least a few other messages covering that column | Same key and nonce, known offset, same-length stand-in |
| **What you recover or produce** | Keystream bytes per column | A keystream byte $K[c] = C_i[c] \oplus G$ | A forged ciphertext that decrypts to attacker-chosen bytes |
| **Evidence of success** | One clear winner in the column scores, such as columns 0 and 5 | Other messages complete real words in context | Decryption shows exactly the chosen bytes |
| **Typical failure** | Gluing without truncating (near-noise printable rate), trusting a top score with NUL bytes, trusting columns with 1 or 2 rows | Counting the host message as evidence, counting a message that shares the true byte, trusting a printable filter on lowercase-heavy text | Length mismatch between what you send and what you want decrypted |
| **Stop signal** | Flat scores: stop and re-triage | Cells checked is 0 (unconfirmed) or below 3 (weak) | Not applicable, but nothing authenticates, so a failure here is a length or offset error |

The two ways to reuse the same algebra are the reuse family (column attack and crib dragging, many messages, no oracle) and the forgery family (chosen-difference edit, one message, an oracle). Routing between them is the detection signature: many messages with no oracle means reuse, one message with an oracle means forgery, flat XOR structure means neither.

### Interleaved Practice Set

> [!question] **Problem 1: Reading the capture**  
> You capture 40 ciphertexts from one service. Their lengths are 31, 44, 17, and 90 bytes, none a multiple of 16. The first 6 bytes of every ciphertext are identical. A teammate says "non-block-aligned lengths prove it isn't AES, and the shared prefix is a coincidence." Give a one-sentence rebuttal to each claim, then say which attack family you start with and what you do first.

> [!check]- Answer & Why  
> **Length claim:** wrong. Non-aligned length only rules out padded block modes. AES-CTR output is the same length as its input, so 31 bytes of ciphertext is perfectly consistent with AES.  
> **Prefix claim:** six identical bytes across 40 samples is far beyond chance coincidence. The likeliest cause is that the same keystream prefix was applied to a plaintext that also starts the same way, which points to a static nonce.  
> **Route:** many messages and no oracle means the reuse family. First, **truncate all ciphertexts to a common length $L$** (do not glue them as they are), then score each column.  
> **Why:** this combines the length-preserving tell, the static-nonce tell, and the routing rule from the detection signature, plus the truncation trap from the column attack.

> [!question] **Problem 2: Which byte is wrong?**  
> After a column attack on 12 messages you can read most of the plaintexts. In column 7, every row decrypts to garbage characters. In column 30, only the row that has the fewest letters is odd, and only one row reaches column 30 at all. What do you suspect in each case, and what should you do next?

> [!check]- Answer & Why  
> **Column 7:** garbled in every row points to a **wrong key byte**, not wrong plaintexts. Re-score the column with another score such as a capital-letter or crib score, or use a known crib to verify.  
> **Column 30:** a column with only one row is a single-byte-XOR problem with one sample, so there is no statistical evidence. Do not trust it. Read the surrounding plaintext in context, and if the text there is predictable, use crib dragging with a guess for that cell.  
> **Why:** a shared keystream byte affects every row that reaches the column. Errors seen in all rows therefore implicate $K_j$, while an error that can only be seen in one row is just a thin column. This links the invariant $C_{i,j} = P_{i,j} \oplus K_j$ to the tail-column trap and the crib-dragging rule.

> [!question] **Problem 3: Checking a crib guess**  
> You guess that byte 12 of message 3 is the letter `e`, giving a key byte $K[12]$. Message 3 now reads perfectly. Messages 1, 5, and 8 reach column 12; message 5 has the same true plaintext byte as message 3 there. After applying your key byte, messages 1 and 8 read as plausible mid-word characters, and message 5 reads as `e`. How many cells count as evidence, and is the guess confirmed?

> [!check]- Answer & Why  
> **Count:** 2 cells (messages 1 and 8). Message 3 is the host and always reads well. Message 5 mirrors the guess because it shares the true byte, so it can only agree with you.  
> **Verdict:** below 3 cells, so **weak**, not confirmed. Also, "plausible mid-word characters" is not enough: accept only when other messages **complete real words** in context. Do not splice the byte into the key yet.  
> **Why:** if the guess $G$ is wrong, every other message is off by $E = P_i[c] \oplus G$, so the other messages are the only way to falsify it. Counting the host or a mirroring message inflates the evidence.

> [!question] **Problem 4: Forging without the key**  
> A server encrypts the 16-byte string `role=guest;uid=07` with AES-CTR and gives you the ciphertext. It has no edit function, but you know the format exactly. You want it to decrypt to `role=admin;uid=07`. Can you do it? If not, say what you would change; if so, give the operation.

> [!check]- Answer & Why  
> **Not as written:** the target string is 17 bytes and the original is 16, so the lengths do not match. The keystream byte for position 16 is not part of what you have, and you cannot extend the ciphertext correctly. Length mismatch is the most common reason a correct-looking attack silently fails.  
> **Fix:** choose a same-length stand-in, for example `role=admin;uid=7` or change a different same-length field. With 16 bytes you want `P_new`, compute $\Delta = P_{old} \oplus P_{new}$ and set $C' = C \oplus \Delta$ at the changed positions only.  
> **Why:** $C \oplus P$ is constant per position for the same key, nonce, and counter block, so XORing the delta into the ciphertext changes the plaintext by the same delta. Nothing authenticates the ciphertext, so the server will decrypt your forgery without complaint.

### Novel Transfer Challenge

> [!question] **A telemetry firmware update**  
> A device sends sensor reports to a base station. Each report is a fixed 24-byte record, sent as AES-CTR ciphertext with no MAC. A firmware bug resets the nonce to the same value after every reboot, and the device reboots often, so you have collected 200 records from different boots. The records share a rigid layout, for example `T=` followed by digits, then `;ID=` followed by a code, then `;S=` and a status word. You also notice that the base station will accept any record that decrypts to a valid layout and will act on a status word of `OK` versus `FAULT`.
>
> (a) Which routing branch from the detection signature applies, and what is your first test? (b) Which columns will be easy and which will be hard? (c) Suppose you recover the keystream for the full 24 bytes. What can you now do that you could not do with the ciphertexts alone, and what can you still not do? (d) Name one reason a printable-character filter could mislead you here.

> [!check]- Answer & Why  
> **(a) Routing:** 200 messages with no oracle means the **reuse family**. First test: check the static-nonce tell, meaning shared prefix or the high-bit-set rate of pairwise XORs, inside the first 10 minutes. The record length is 24 bytes, so $L = 24$ is **chosen** from the common length and there is nothing to search for. If the XOR structure is flat, stop and re-triage.  
> **(b) Easy and hard columns:** every column has up to 200 rows, so there is plenty of statistical evidence, and the thin-tail problem does not apply. The hard columns are the ones whose plaintext is least varied or least readable: fixed literal bytes such as `T=`, `;ID=`, and `;S=` give a single constant plaintext byte for the whole column, so the column has nothing to score against, and a crib is the right tool there. Digit-only columns have a narrow alphabet that can make several candidate key bytes look similar, so re-score with a digit-aware score rather than trusting the top one.  
> **(c) What you gain and lack:** with the 24-byte keystream you can decrypt **every** record from any boot, and you can **forge** a record yourself: pick any 24-byte plaintext, XOR it with the recovered keystream, and send that. The same-nonce reset means the keystream is the same for every record, so your forgery will decrypt correctly, for example a `FAULT` where the real status was `OK`. What you still do **not** have is the AES key. You hold `AES(key, nonce‖counter)` for the counters this nonce covers, so you cannot produce keystream for another nonce or longer than 24 bytes. Both capabilities need no further oracle, because nothing authenticates the record.  
> **(d) Filter pitfall:** digits, uppercase letters, and punctuation dominate this layout, and a printable filter treats many wrong candidates as acceptable. This is the same lowercase-and-structure weakness seen in crib dragging, in reverse: a filter that is too lenient accepts wrong bytes. Cross-check by reading the whole record in context, and confirm with at least three independent cells for any crib-based fix.  
> **Why this synthesis works:** the nonce reset gives you the reuse mechanism from the column attack (it02), the fixed layout supplies cribs (it03), the lack of a MAC gives you the forgery from the chosen-difference edit (it04), and the length-preserving, static-nonce tells (it05) justify the whole approach. The root cause throughout is that the keystream depends on the position and not on the message, so reusing it hands the attacker the XOR mask.
