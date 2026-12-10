## Cut-and-Paste Block Forgery

### Advance Organizer

**Goal:** given an oracle that encrypts a structured string (think: a web app serializing your profile into a cookie, then encrypting it) under AES-128-ECB, build a *different* ciphertext — one the oracle never directly produced — that decrypts to a plaintext with a privilege field you were never allowed to set.

**Prerequisite refreshers (one line each):**

- ch04.it01 — PKCS#7 padding appends `N` bytes of value `N` so plaintext hits a block-size multiple; the last block always carries a pad, even if that means a full extra block of `0x10`.
- ch04.it02 — You already confirmed the target is ECB (not some other mode) by spotting repeated 16-byte ciphertext chunks when plaintext repeats.
- HTTP/cookies — a cookie value is just a string the server parses back into key=value pairs; whatever bytes decrypt out get parsed, no matter how they got there.

**When this applies:** you have (a) an oracle that encrypts attacker-influenced plaintext under a *fixed, unknown* ECB key, (b) a predictable serialization template around your input, and (c) a privileged field in that template you cannot write directly (it's appended after your input, or the server strips the characters you'd need to inject it).

> [!question] Entry Prediction  
> The server builds `"email=" + your_input + "&uid=10&role=user"`, strips any `&` or `=` you type, then encrypts the whole thing with AES-ECB under a key you never see. You get back ciphertext; you can also hand it ciphertext and get the decrypted *string* back (not re-displayed, just confirmation it parsed). Can you get a decrypted result containing `role=admin` — without ever having the string `role=admin` exist anywhere in plaintext you submitted?

> [!check]- Answer & Why  
> Yes. You never need to *submit* `role=admin`. You need the ciphertext for a message that *coincidentally* contains the bytes `admin` followed by valid PKCS#7 padding, sitting in its own 16-byte block — and you need a *second* ciphertext where `role=` ends exactly on a block boundary, so the block after it is disposable. Then you swap one ciphertext block for the other. ECB encrypts each 16-byte block with no reference to its neighbors, so a block is valid wherever you put it — this is **block independence**, and it's the whole attack.

### Conceptual Why + Worked Example

**Why it works:** AES-ECB is, per block, just `ciphertext_block = AES_encrypt(key, plaintext_block)`. There is no chaining, no running state carried from one block to the next (that's a different mode's problem, out of scope here). So if block 2 of message X and block 2 of message Y were both encrypted under the same key, and you drop block 2 of Y's ciphertext into X's ciphertext stream, decryption still recovers 16 correct plaintext bytes at that position — the cipher has no way to know the block "doesn't belong." This is **ciphertext block splicing**: cutting 16-byte ciphertext units out of one encryption and reassembling them into a different sequence.

The lever that makes splicing *useful* rather than just structurally valid is **alignment engineering**: choosing the length of your attacker-controlled input so that the content you care about — the word `admin`, or the boundary right before `role=` — lands exactly on a 16-byte seam. You don't control the template text, but you control your own input's length, and that's enough to slide everything after it left or right by any amount.

**Real artifact:** Cryptopals Set 2, Challenge 13, "ECB cut-and-paste" (cryptopals.com/sets/2/challenges/13) — a retired, publicly archived training challenge built exactly for this technique. Environment: Debian 12 (bookworm), `python3` 3.11.2, `pycryptodome==3.20.0` (`pip install pycryptodome`).

```mermaid
graph TD
    subgraph "Capture: admin block"
    A0["block0: email=AAAAAAAAAA (16B)"] --> A1["block1: admin + 0x0b*11 (16B)"]
    A1 --> A2["block2: rest + pad (discarded)"]
    end
    subgraph "Align: role= at boundary"
    B0["block0+block1: email=foo12@bar.com&uid=10&role= (32B)"] --> B2["block2: user + 0x0c*12 (discarded)"]
    end
    A1 -.spliced in place of.-> B2
    B0 --> F["Forged ciphertext: B0 blocks + A1"]
    F --> D["Decrypts to: ...role=admin + valid pad"]
```

The oracle under attack:

```python
# Debian 12, python3.11.2, pycryptodome==3.20.0
from Crypto.Cipher import AES
import os

KEY = os.urandom(16)  # fixed per session, attacker never sees this

def profile_for(email):
    email = email.replace('&', '').replace('=', '')   # delimiter stripping
    return f"email={email}&uid=10&role=user"

def pkcs7_pad(data, bs=16):
    n = bs - (len(data) % bs)
    return data + bytes([n]) * n

def encrypt_profile(email):
    pt = pkcs7_pad(profile_for(email).encode())
    return AES.new(KEY, AES.MODE_ECB).encrypt(pt)

def decrypt_profile(ct):
    pt = AES.new(KEY, AES.MODE_ECB).decrypt(ct)
    return pt[:-pt[-1]].decode()
```

The server strips `&` and `=` from your email — this is the **delimiter sanitizing**, and the misconception to retire right now:

**Wrong hypothesis:** "Stripping `&`/`=` from input stops forgery of `role=admin`." **Evidence that kills it, step by step:**

```python
# Step 1 — capture a ciphertext block that decrypts to "admin" + valid pad
admin_email = "A"*10 + "admin" + chr(11)*11      # 10 + 5 + 11 = 26 bytes
ct1 = encrypt_profile(admin_email)
# plaintext = "email=" (6) + "AAAAAAAAAA" (10) -> block0 (16B exact)
#           + "admin" + 0x0b*11                -> block1 (16B exact)
admin_block = ct1[16:32]

# Step 2 — align "role=" to end exactly on a block boundary
align_email = "foo12@bar.com"                    # 13 bytes, chosen by length math
ct2 = encrypt_profile(align_email)
# "email=" (6) + "foo12@bar.com" (13) + "&uid=10&role=" (13) = 32 bytes exact
# -> block0+block1 end precisely after "role="; block2 = "user"+0x0c*12 (discard)

forged = ct2[:32] + admin_block
print(decrypt_profile(forged))
# -> "email=foo12@bar.com&uid=10&role=admin"
```

The `admin` string never touched the `&`/`=` stripping logic — it rode in through the `email` field in a position the sanitizer was never defending, packaged as a complete valid-padding block. Sanitizing characters does nothing to a technique that only ever moves *whole ciphertext blocks*.

### Faded Example

> [!question] Faded Step — fill in the alignment math  
> Same oracle, but the template is now `"email=" + email + "&uid=77&role=user"` (note: `uid=77`, two digits, same length as before — template unchanged in length). You need an email string whose length makes `&uid=77&role=` end exactly on a 16-byte boundary. `"email="` is 6 bytes, `"&uid=77&role="` is how many bytes, and what email length do you need?

> [!check]- Answer & Why  
> `"&uid=77&role="` = 13 bytes (count it: `&,u,i,d,=,7,7,&,r,o,l,e,=` → 13 characters). You need `6 + len(email) + 13 ≡ 0 (mod 16)`, i.e. `len(email) ≡ -19 ≡ 13 (mod 16)`. Any 13-byte email works — `"foo12@bar.com"` again, since the template length didn't actually change (`10`→`77` is still 2 digits). The admin-block capture from Step 1 is untouched because it never depended on the `uid` value at all — it only cared about `"email="` + 10 filler bytes landing block0, and `admin`+pad landing block1 clean.

### Boundary Conditions & Failure Modes

- **Requires ECB specifically.** This depends on block independence; confirm the mode first with the repeated-chunk test from ch04.it02 before investing time here. If that test is negative, stop — this technique doesn't transfer to other modes without different machinery.
- **Requires a predictable, stable template.** If the server randomizes field order or injects random padding/salt per request, your alignment math breaks on every call — re-derive it per observed sample, or re-triage.
- **Requires the privileged field to be attacker-adjacent in the *decrypted structure*,** not necessarily attacker-writable directly. If the field is validated against a server-side allowlist *after* decryption (not just parsed), splicing still decrypts correctly but the forged value may be rejected downstream — check the full validation path, not just the parser.
- **Timebox:** 20–30 minutes to confirm template format and compute both alignment offsets by hand on paper; if you're still guessing block boundaries past that, write out the plaintext byte-by-byte with indices rather than guessing — re-triage before brute-forcing.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted — build the forgery  
> Template is `"user=" + username + "&level=low"` (no trailing field after `level=`, so `low` + its pad *is* the last block). You want the decrypted result to end in `level=admin` + valid padding. Which ciphertext block do you need to capture, and which block from a second encryption do you discard and replace?

> [!check]- Answer & Why  
> Capture: craft `username` so `"user="` (5 bytes) + filler lands a block boundary (filler = 11 bytes), followed by `"admin"` + 11 bytes of `0x0b` pad — that whole block is your admin block (same mechanic as before: 5+11=16 filler block, then 5+11=16 admin+pad block). Discard/replace: craft a *second* username whose length makes `"user="+username+"&level="` end exactly on a boundary, so the final block of that encryption is `"low"+pad` — discard that trailing block and append your captured admin block in its place. The result decrypts to `user=...&level=admin` with correct padding, because it's the *last* block, same as in the worked example.

> [!question] Transfer — novel case  
> Same attack idea, but now the privileged field sits in the *middle* of the template, with more fields after it: `"u="+username+"&role="+ROLE +"&session=xyz123"`. Why does cut-and-paste get harder here, even though block independence still holds?

> [!check]- Answer & Why  
> Block independence still holds — any individual block still decrypts correctly regardless of neighbors. The difficulty is alignment, not cryptography: your forged `admin` block must occupy *exactly* the block(s) the `role=` value would have occupied, and everything after it (`&session=xyz123` + its own padding) has to still be present and correctly block-aligned in the final ciphertext, or the parser reads garbage past your splice. You now need two alignment computations instead of one — one to land `role=` on a boundary, and one to land the content after it back on a boundary too — and if `ROLE`'s length differs from `admin`'s length, you've also shifted every byte after it by the difference, breaking the second alignment. This is a sizing problem, not a new attack.

### Retention Anchors

- **Decision trigger:** oracle encrypts attacker-influenced input under fixed ECB key + predictable template + a field you can't write directly but want to forge → consider cut-and-paste before anything else.
- **Invariant:** in ECB, `ciphertext_block[i]` depends only on `plaintext_block[i]` and the key — never on position, never on neighbors. That's the entire license to splice.
- **Core move, two halves:** (1) engineer a request whose ciphertext contains a block that *is* your desired content + valid pad; (2) engineer a second request whose ciphertext has a disposable trailing/target block exactly where you need to insert it.
- **Error trap:** forgetting the pad byte value must match the *actual* pad length of your injected content (`admin` → pad value `0x0b`, not `0x10` or any other constant) — get this wrong and the final decrypt throws a bad-padding error instead of parsing.
- **Killed misconception, restated:** sanitizing structural characters (`&`, `=`) defends against *injecting new structure as plaintext*. It does nothing against *reusing whole ciphertext blocks the server itself produced* — the attack never needs the forbidden characters to exist in any plaintext you submit.
- **Spiral connection:** ch03.it04's edit oracle let you flip individual plaintext bits by touching ciphertext bytes directly, because the cipher there XORs against a keystream. This attack is cruder but more powerful in ECB: you don't edit bytes, you swap entire 16-byte blocks wholesale — same family of idea (attacker-observable structure in how ciphertext maps to plaintext), different lever.

Next: ch04.it05 — ECB Detection Signature (back to recognition: the visual tell that told you ECB applied in the first place).
