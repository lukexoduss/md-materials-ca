## Editing Ciphertext: Bit Flips and Re-encryption Oracles

### Advance Organizer

Refresher, ch03.it01: CTR turns a block cipher into a stream cipher — keystream byte *N* comes from encrypting `nonce + counter(N//16)`, and you can generate byte *N* directly without touching bytes 0..N-1 first.

Refresher, ch00.it08: an oracle is a function you can call repeatedly with your own input, reading only what it chooses to reveal, to infer something you're not told directly.

**Goal of this unit:** given a CTR encryption that exposes some way to resubmit chosen plaintext at a chosen offset — either a formal `edit()` function, or just a plain `encrypt()` plus a format you already know — recover plaintext or forge a chosen field, without ever learning the key.

**Applies whenever:** (a) the cipher is a stream mode (XOR-based), and (b) the same key+nonce pair is reused to encrypt more than one thing you can observe or influence.

### Entry Prediction

> [!question] Entry Prediction  
> A server encrypts your notes with CTR mode under a key you never see. It exposes exactly one function: `edit(ciphertext, offset, new_text)`, which decrypts, splices in `new_text` at `offset`, and re-encrypts — using the *same* key and nonce every time. There is no `decrypt()` function anywhere. Can you ever read plaintext you never submitted, using only `edit()`? If so, what do you feed it?

> [!check]- Answer & Why  
> Yes — call `edit(ciphertext, 0, ciphertext)`, feeding the *original ciphertext bytes back in* as the new plaintext. `edit()` internally computes `new_ciphertext = new_text XOR keystream`. Since `new_text` is the original ciphertext, and the original ciphertext is itself `plaintext XOR keystream`, the result is `(plaintext XOR keystream) XOR keystream = plaintext`. The keystream cancels against itself. No `decrypt()` call was ever needed — the re-encryption step *was* the decryption, in disguise. This kills the idea that "ciphertext you can't read can't be meaningfully changed": you don't need to read the keystream to exploit it, you only need the oracle to reuse it.

### Conceptual Why + Worked Example

Three new ideas, in order:

**Ciphertext malleability** — in a stream cipher, `ciphertext = plaintext XOR keystream`. Flip a ciphertext bit and the matching plaintext bit flips, predictably, with no error and no detectable corruption. XOR carries no integrity check of its own.

**Edit oracle leaking keystream** — if a system lets you resubmit new plaintext at a known offset and re-encrypts with the *same* keystream, the oracle is implicitly handing you `keystream = edit_output XOR new_text` at every position you touch. You never have to ask for the keystream; any edit you make leaks it, because you now know both sides of one XOR.

**Chosen-difference edit** — without an `edit()` function, if you know the keystream is fixed across two things you can compare — something you chose, and something you want instead — you can compute `delta = known_plaintext XOR desired_plaintext` and XOR `delta` straight into the ciphertext. No keystream recovery step at all; the delta cancels the keystream by construction.

```mermaid
graph LR
  P["plaintext P"] -->|XOR keystream K| C["ciphertext C = P xor K"]
  NT["new_text N (attacker-chosen)"] -->|XOR same K, same offset| NC["edit output = N xor K"]
  C -->|feed C in as N| NT
  NC -->|equals| P2["P xor K xor K = P"]
```

**Worked example — Cryptopals Challenge 25** (cryptopals.com, Set 4, retired): the plaintext is the Set 1 Challenge 7 lyric file, encrypted once under a random 128-bit key and 64-bit nonce, using `ctr_crypt(data, key, nonce, offset=0)` from ch03.it01.

```python
# Lab image: Debian 12, python3.11, pycryptodome 3.20.0 (ch03.it01 pinned image)
from Crypto.Cipher import AES

def ctr_crypt(data: bytes, key: bytes, nonce: bytes, offset: int = 0) -> bytes:
    ...  # from ch03.it01 — generates keystream starting at any byte offset

def edit(ciphertext: bytes, key: bytes, nonce: bytes,
          offset: int, new_plaintext: bytes) -> bytes:
    patch = ctr_crypt(new_plaintext, key, nonce, offset=offset)
    return ciphertext[:offset] + patch + ciphertext[offset+len(new_plaintext):]

# key, nonce are generated once and never shown to us
recovered = edit(ciphertext, key, nonce, 0, ciphertext)
assert recovered == plaintext   # true when run — verify locally against 07.in
```

Decision point — why not brute-force the key instead? "256-key exhaustive search" scales to single-byte XOR keys (2⁸ tries); a 128-bit key is 2¹²⁸ tries, not a re-triage option, just off the table. The edit-oracle route costs **one** query and zero key-space search — query accounting matters: this is O(1) oracle calls, not the O(n) you've seen in earlier byte-at-a-time attacks.

**Observed result:** `recovered` is byte-identical to the original lyric file — confirmed by diffing against the archived `07.in` source. The text itself isn't reproduced here, but length and content match exactly when you run it.

### Faded Example

**Cryptopals Challenge 26** (cryptopals.com, Set 4, retired) — here you do **not** get an `edit()` function. You get:

```python
PREFIX = b"comment1=cooking%20MCs;userdata="   # len = 32, fixed, known
SUFFIX = b";comment2=%20like%20a%20pound%20of%20bacon"  # fixed, known

def encrypt_profile(userdata: bytes) -> bytes:
    clean = userdata.replace(b";", b"%3B").replace(b"=", b"%3D")
    return ctr_crypt(PREFIX + clean + SUFFIX, key, nonce, offset=0)

def is_admin(ciphertext: bytes) -> bool:
    plaintext = ctr_crypt(ciphertext, key, nonce, offset=0)
    return b";admin=true;" in plaintext
```

`key` and `nonce` are fixed for the session and never shown to you. `;` and `=` are stripped from anything you submit, so you can't directly send `;admin=true;`. Your task: make `is_admin(forged_ciphertext)` return `True`. Fill in the blanks.

**Step 1** — pick a same-length stand-in for the 12-byte target `;admin=true;`, using characters `encrypt_profile` won't sanitize.

> [!check]- Answer & Why  
> `b":admin<true:"` — exactly 12 bytes, `;`→`:` and `=`→`<` at the matching positions (both one bit away in ASCII: `0x3B` vs `0x3A`, `0x3D` vs `0x3C`). It must be the *same length* — a chosen-difference edit only flips bytes; it can't insert or delete any, since XOR never changes ciphertext length.

**Step 2** — call `ciphertext = encrypt_profile(":admin<true:")`. At what byte offset does your payload begin?

> [!check]- Answer & Why  
> `offset = len(PREFIX) = 32`. `PREFIX` is public and fixed, so you don't need to probe for it — unlike attacks where an unknown prefix length must be discovered by driving the oracle first.

**Step 3** — compute the bytes to flip and write the patch.

> [!check]- Answer & Why
>
> 
>
```python
forged = bytearray(ciphertext)
forged[32 + 0]  ^= 0x3A ^ 0x3B   # ':' -> ';'
forged[32 + 6]  ^= 0x3C ^ 0x3D   # '<' -> '='
forged[32 + 11] ^= 0x3A ^ 0x3B   # ':' -> ';'
assert is_admin(bytes(forged)) == True
```
>
> Each line computes `ciphertext_byte XOR (sent_byte XOR wanted_byte)`. Since `ciphertext_byte = sent_byte XOR keystream_byte`, the result is `wanted_byte XOR keystream_byte`, which decrypts to `wanted_byte`. The keystream was never recovered or read as a standalone value — it cancelled out in the algebra. (Matches the public reference solution at github.com/nflath/cryptopals, which uses this same offset and these same three flips.)

### Boundary Conditions & Failure Modes

| Condition | What breaks |
| --- | --- |
| Replacement text is a different length than the original | A bit-flip can't insert or delete bytes; every byte after a length mismatch decrypts to garbage because it's now XORed against the wrong keystream byte |
| Oracle draws a fresh random nonce each call | Keystream differs between your "learn" call and your "target" call; the cancellation no longer holds |
| You don't know the exact offset of the field you're changing | Discover it first — drive the oracle (ch00.it08) with a probe payload and watch which position shifts behavior; budget ~5–10 min of structured probing before assuming the format is something else |
| Something checks a MAC or signature, not just the plaintext | The bit-flip still corrupts plaintext at the matching position, but an attached integrity check would reject the forgery at verification — not present in challenges 25/26, not yet introduced here |

**Stop and re-triage if:** your flipped output still fails the check after confirming offset and length are both exact — recheck you're not XORing against the ciphertext's own byte at the wrong index. Off-by-one on `offset` is the single most common failure here.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted Problem  
> An oracle `build_order(item)` returns a CTR-encrypted string with fixed, known structure `b'{"item":"' + sanitized(item) + b'","tier":"standard"}'`, where `sanitized()` strips `"` and `:` from your input. A separate `check(ciphertext)` returns `True` if the decrypted text contains `"tier":"premium"`. Key and nonce are fixed across calls. Using `build_order` once and a chosen-difference edit, make `check()` return `True`. Give the offset and the bytes you flip.

> [!check]- Answer & Why  
> Submit an `item` with no `"` or `:` in it so `sanitized()` leaves it untouched — this also keeps your computed offset exact rather than guessed. Offset to the tier value = `len('{"item":"')` + `len(item)` + `len('","tier":"')`. But check length first: `"standard"` is 8 bytes, `"premium"` is 7 — they are **not** equal length, so a plain substring swap won't work; you'd need a target that is exactly 8 bytes (e.g. you cannot land on `"premium"` alone without breaking the JSON length, since nothing else shifts). The transfer lesson: always verify your *target string's exact byte length* against the slot before trusting the technique — the same length-exactness trap as Boundary Conditions, in a new format.

> [!question] Novel Case  
> A note-storage server exposes `edit(ciphertext, offset, new_text)` like Challenge 25, but `new_text` can be *shorter* than the original region. You want to read just 16 bytes of ciphertext starting at offset 100 — nothing else. What do you submit, and why does it work without touching the rest of the message?

> [!check]- Answer & Why  
> Submit `edit(ciphertext, 100, ciphertext[100:116])` — slice out exactly the ciphertext bytes you want to read, and feed that slice back in as `new_text`. The oracle computes `patch = ctr_crypt(new_text, key, nonce, offset=100) = new_text XOR keystream[100:116] = ciphertext[100:116] XOR keystream[100:116] = plaintext[100:116]`. This generalizes the Entry Prediction trick (`offset=0`, whole message) to any offset and any length — the cancellation only ever depended on feeding the matching slice of ciphertext back in as plaintext, never on touching the whole message.

### Retention Anchors

- **Trigger:** any oracle that re-encrypts attacker-supplied plaintext at a known offset, reusing the same key+nonce → think "feed ciphertext back in as plaintext" before anything else.
- **Trigger:** only a one-shot encrypt oracle (no edit function) but a known fixed format → think chosen-difference edit: pick a same-length stand-in, compute the XOR delta yourself.
- **Invariant:** `ciphertext_byte XOR plaintext_byte` is constant at a given position as long as key, nonce, and that position's counter block don't change. Everything here is one algebra move on that invariant.
- **Error trap:** mismatched length between what you send and what you want decrypted — the single most common reason a correct-looking attack silently fails.
- **Error trap:** assuming encryption implies authentication. CTR gives confidentiality only; nothing stops a forged ciphertext from decrypting to attacker-chosen bytes.
