## Chapter 4 Synthesis: AES-ECB: Determinism as a Leak

This chapter rests on one fact: ECB encrypts every 16-byte block independently under one key, so equal plaintext blocks give equal ciphertext blocks. Padding sets up the block layout, detection reads the repeats, suffix recovery exploits them to read a secret, and cut-and-paste exploits them to write a forgery.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Block boundaries + PKCS#7<br/>(pad to a multiple of 16, n in 1..16)"] --> B["ECB core property<br/>one key, one permutation per block<br/>equal plaintext block = equal ciphertext block"]
    B --> C["Detecting ECB<br/>repeat_count on 16-byte blocks<br/>48-byte probe if an oracle exists"]
    C -->|"positive count is proof<br/>(2^-128 chance rate)"| D["Byte-at-a-time suffix recovery<br/>input BEFORE unknown suffix<br/>at most 256 calls per byte"]
    C -->|"positive count is proof"| E["Cut-and-paste forgery<br/>build blocks you want,<br/>splice server-made ciphertext"]
    A -->|"pad_len recomputed each step,<br/>final pad bytes are not secret"| D
    A -->|"injected block needs correct pad value<br/>(admin = 0x0b)"| E
    C -->|"static file only,<br/>no oracle"| F["Identification only<br/>no read or write attack"]
    D --> G["ECB Detection Signature<br/>triage, then pick read, write, or identify"]
    E --> G
    F --> G
```

### Side-by-Side Discrimination Table

| Question | Detecting ECB | Byte-at-a-time suffix recovery | Cut-and-paste forgery |
| --- | --- | --- | --- |
| **Goal** | Decide whether the mode is ECB | **Read** a hidden suffix | **Write** a ciphertext the server accepts |
| **What you need** | A static artifact (`repeat_count`) or an oracle (48-byte probe) | An encryption oracle that appends a fixed unknown value after your input | An oracle with a predictable template, plus a ciphertext the server will decrypt and parse |
| **Core move** | Count duplicate 16-byte blocks | Align so exactly one byte in the target block is unknown, then match a 256-entry dictionary | Engineer one request whose block is your content plus valid pad, and another with a disposable block where it must go |
| **Invariant** | Positive count is conclusive. Zero count proves nothing | Exactly one unknown byte per target block | `ct[i]` depends only on `pt[i]` and the key, never on position or neighbors |
| **Typical failure** | Treating a zero count as "not ECB", or treating `len % 16 == 0` or same-input-same-output as proof | Not recomputing `pad_len`, which gives garbage instead of a crash. Mistaking final pad bytes for secret | Wrong pad value, so decryption throws a bad-padding error |
| **Needs the key?** | No | No | No |
| **Does not transfer when** | You have no repeated chosen input and no oracle | The secret comes before your input | You cannot get the server to decrypt an edited ciphertext |

Quick rule: passive artifact means identify. Oracle plus appended secret means read. Oracle plus accepted edited ciphertext means forge.

### Interleaved Practice Set

> [!question]  
> **Problem 1.** You get a 64-byte file with no oracle. Its length is a multiple of 16 and its byte distribution looks uniform. Blocks 1 and 3 are identical. A teammate says, "Length is a multiple of 16 and the distribution is uniform, so it's definitely ECB." What can you actually conclude, and what was wrong with each argument?

> [!check]- Answer & Why  
> You can conclude it is ECB, but only because of the repeated blocks. Blocks 1 and 3 matching is proof, because the chance of a coincidental collision is about $2^{-128}$.
>
> - The length check is necessary but not sufficient. Padded stream-mode controls also land on multiples of 16.
> - The byte distribution is blind to block structure, so it says nothing here.
> - With only a static file, you have identified the mode. No read or write attack follows without an oracle.

> [!question]  
> **Problem 2.** Your byte-at-a-time recovery script runs without crashing, but the output is garbage after the first few bytes. It recovers `Rollin'`  correctly and then drifts. Name two likely causes from this chapter and how you would check each.

> [!check]- Answer & Why
>
> - **`pad_len` not recomputed each iteration.** Alignment breaks silently, so the target block no longer has exactly one unknown byte and the dictionary comparison becomes meaningless. Check that the filler length shrinks by one per recovered byte and resets when you move to the next block.
> - **Wrong `block_size` or `base_len`.** If a lookup returns `None`, treat it as "the alignment assumption is wrong," not "the attack failed." Re-derive the block size and the baseline length.
> - A related trap: if you reach the end and start "recovering" `\x01`, `\x02`, and so on, those are the final PKCS#7 pad bytes, not secret content.

> [!question]  
> **Problem 3.** An oracle builds `email=<yours>&uid=10&role=user`, encrypts it under ECB, and strips `&` and `=` from your input. You want `role=admin`. Describe the two requests you would make, which block you take from each, and why the pad byte of the injected block matters.

> [!check]- Answer & Why
>
> - **Request A:** position `admin` plus valid padding at the start of its own block. Pad `admin` (5 bytes) with eleven `\x0b` bytes, since $n = 16 - 5 = 11$. Take that ciphertext block.
> - **Request B:** choose an email length so `role=` ends exactly on a block boundary and `user` sits alone in the last block. Take every block except that disposable final one.
> - **Splice:** B's blocks followed by A's `admin` block.
> - **Pad value matters:** the server's final decrypt runs strict PKCS#7 unpadding. If the injected block's pad bytes are not `0x0b`, you get a bad-padding error instead of a parsed `role=admin`.
> - **Why sanitizing fails:** you never submit `&` or `=` in a forged plaintext. You reuse blocks the server itself produced.

> [!question]  
> **Problem 4.** A colleague says, "We should prevent the suffix attack by adding PKCS#7 padding to the plaintext before encrypting." Another says, "No, CTR would fix the padding problem, so add padding to CTR." Evaluate both statements using the chapter's invariants.

> [!check]- Answer & Why
>
> - **First statement is wrong.** The oracle already pads (every ECB use must, with $n \in \{1,\dots,16\}$). The attack works because the padded blob is still block-wise deterministic, and padding does nothing to stop that.
> - **Second statement is wrong too.** CTR needs no padding, so reaching for a padding scheme to "fix" CTR is an error trap from the first unit. It also misses the point: the leak is determinism, which CTR avoids through its keystream, not through padding.
> - Real mitigation: avoid ECB, since determinism is the property that leaks. No amount of padding fixes it.

### Novel Transfer Challenge

> [!question]  
> A web app issues a session cookie by encrypting `user=<name>;plan=free;pad=<random>` under one fixed AES key, and returns the ciphertext as hex. You can register any name, but `;` and `=` are rejected. The app decrypts the cookie on every request and parses it. You have no key and no source code, and you can create as many accounts as you like. The `<random>` value is fixed per account.
>
> 1. Describe how you would confirm the mode with what you can control.
> 2. Explain how you would try to obtain `plan=premium`, and name one thing that could make it fail.
> 3. Say whether byte-at-a-time recovery would help here, and why or why not.

> [!check]- Answer & Why  
> **1. Confirm the mode.** Register a name that places 48 identical bytes intact across at least two aligned blocks, regardless of the starting offset. Split the returned ciphertext into 16-byte blocks and run `repeat_count`.
>
> - A positive count is conclusive.
> - A zero count does not rule out ECB. It could mean your input did not land aligned, so check the layout before giving up.
>
> **2. Forge `plan=premium`.** This is cut-and-paste:
>
> - Request A: choose a name so that `premium` plus the correct pad sits at the start of a block ($7$ bytes of `premium`, so nine `\x09` bytes). Keep that ciphertext block.
> - Request B: choose a name length so `plan=` ends exactly on a block boundary, then take the blocks before the one that begins with `free`.
> - Splice B's leading blocks with A's `premium` block, and submit the new cookie.
>
> Ways it can fail:
>
> - **Wrong pad value** (`0x09` here), which gives a bad-padding error.
> - **The trailing `;pad=<random>` field.** After `premium`, the server expects the remaining structure to parse. If your splice drops that suffix, the cookie may be malformed, so you may need to include the original trailing block or blocks from B so the template still parses. If your forged block makes the plaintext unparseable, the server rejects it.
>
> **3. Byte-at-a-time recovery.** Only partly. It needs an oracle that appends a fixed unknown value after your input. Here your input comes before `;plan=free;pad=<random>`, and the random value is fixed per account, so in principle you could recover that suffix for one account, but it is not what you need for forgery. The forgery goal is writing a block, not reading a secret. Also, if the secret came before your input, this exact procedure would not transfer. The right tool is cut-and-paste, and none of these attacks needs the key.
