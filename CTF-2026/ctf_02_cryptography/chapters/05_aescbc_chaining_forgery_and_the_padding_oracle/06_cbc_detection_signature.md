## CBC Detection Signature

### Advance Organizer

You are at **Chapter 5/10, Unit 33/57 (ch05.it06)**. The last two units handed you two complete weapons: `ch05.it04` gave you full padding-oracle decryption against a strict, byte-by-byte PKCS#7 check; `ch05.it05` gave you IV-as-key recovery when a server reuses its initialization vector as its encryption key. Both units told you, up front, which attack to run.

Real engagements and real CTF boxes don't do that. You get a binary, a pcap, or a server that answers requests — and nothing else. The skill this unit builds is **triage**: reading the artifacts (error text, timing, response codes, what you're allowed to touch) and naming the misuse class *before* you write a single line of exploit code. Get the classification wrong and you burn your 90-minute timebox implementing the wrong primitive.

The field case for this unit is real and retired: **CVE-2014-3566**, the 2014 "POODLE" flaw in SSLv3's CBC padding. It is a padding oracle — but a coarser, noisier one than the oracle in `ch05.it04`, and recognizing *how* it's coarser is the actual lesson.

---

> [!question] Entry Prediction  
> A legacy SSLv3 endpoint behaves like this: you send it a tampered TLS record. Most of the time the connection drops instantly. Occasionally — roughly 1 time in 256 — it doesn't drop, and the server appears to keep processing. No error text is ever returned in either case; the only signal is whether the connection survives.
>
> Before reading on: is this (a) not exploitable, because there's no explicit error message, (b) a padding oracle, same family as `ch05.it04`, or (c) something else entirely?
>
> [!check]- Answer & Why  
> **(b)** — with a caveat. It's still an **oracle as a queryable function** (established `ch03`/`ch04`): one bit of information (survive / drop) per query, which is all a padding oracle has ever needed — `ch05.it04` never required a text error either, just a reliably distinguishable server behavior. The caveat: the *hit rate* (1-in-256, not 1-in-1) tells you this is a cruder check than strict PKCS#7, and that difference changes your attack plan. That's the new signature this unit names: **distinct error or timing response**, and its shape matters as much as its existence.

### Intuition to Formalism (Concreteness Fading)

**Concrete scenario.** A browser is tricked into talking SSLv3 to a bank site under MITM. The attacker intercepts the handshake and forces a downgrade to SSLv3, then goes to work on a CBC-encrypted HTTPS record carrying the user's session cookie. [oreilly](https://www.oreilly.com/library/view/advanced-infrastructure-penetration/9781788624480/1e67a927-aef4-492d-8976-0052c44ccad0.xhtml)

**Why SSLv3 specifically is soft here:** SSL 3.0, as implemented in OpenSSL and other products, uses nondeterministic CBC padding, which makes it easier for an attacker sitting in the middle to recover plaintext through a padding-oracle attack. Concretely: SSLv3 padding fills with arbitrary bytes, and only the last byte — the declared padding length — carries any meaning. Compare that to TLS's PKCS#7, where every padding byte must equal the padding length, which is why the same trick does not work against TLS. [CVE-2014-3566 - Vulnerability Details - OpenCVE +2](https://app.opencve.io/cve/CVE-2014-3566)

**Representational table** — what each oracle actually inspects:

| Oracle | Bytes checked | Decision rule |
| --- | --- | --- |
| Strict PKCS#7 (`ch05.it04`) | all `pad_len` trailing bytes | every one of them `== pad_len` |
| SSLv3 / POODLE (CVE-2014-3566) | **1 byte** (the last) | last byte `== block_size − 1` |

**Abstract invariant rule:** an oracle's exploitability is proportional to how many bits of the ciphertext it actually re-derives and checks against plaintext. Strict PKCS#7 checks up to 16 independent conditions; SSLv3 checks exactly one specific value. Fewer conditions checked → fewer "bugs" to land on by chance → *lower* success rate per query, not higher — this is the inversion most learners get backward, and it's the thing Entry Prediction was testing.

### First-Principles Mechanism & Misconceptions

**The causal chain.** POODLE's attacker doesn't guess the padding-length byte randomly in open air — that's one input into a **previous-block chaining** edit (established, `ch05.it04`/`ch05.it05`): the attacker engineers the HTTP request length (junk query-string bytes) so a target secret byte lands as the *last byte of some block*, then replays an **earlier** ciphertext block into the position where the server expects a full block of padding. Decrypting that spliced block, under CBC's **pre-XOR intermediate state**, yields *the secret byte XORed with known material*. If that result happens to equal `0x0F` (15 — "this whole block is padding"), SSLv3 accepts it and the connection survives; any other value and the record is rejected outright. The oracle exists precisely because a correct full-block padding for SSLv3 only requires that one last byte to read 15 (`0x0F`, meaning 15 padding bytes plus the length byte itself = one 16-byte block), while the other 15 bytes are never specified or checked. [arxiv](https://arxiv.org/pdf/1707.03473)

I ran this locally rather than against a network target — the real published PoC does the same, since the reference implementation demonstrates the attack by encrypting a secret with AES-CBC and recovering it byte-by-byte purely from the oracle's response, with no live server involved. Same mechanism, zero legal/ethical surface area, fully runnable. [github](https://github.com/mpgn/poodle-PoC/blob/master/poodle-poc.py)

```bash
# Lab image: Debian 12 (bookworm), python3 3.11, python3-cryptography 38.0.4-3+deb12u1 (apt)
pip show cryptography | head -2
# Name: cryptography
# Version: 38.0.4
```

**Predict-then-run transcript** (established habit, `ch01`): before running, predict the strict-PKCS#7 hit rate and the SSLv3 hit rate over 256 guesses of one unknown byte. Most learners predict SSLv3 ≥ strict — the opposite is true.

```python
def strict_pkcs7_oracle(key, iv, ct):          # ch05.it04 model
    pt = aes_cbc_decrypt_raw(key, iv, ct)
    pad_len = pt[-1]
    if pad_len == 0 or pad_len > 16:
        return False
    return all(b == pad_len for b in pt[-pad_len:])

def sslv3_full_pad_block_oracle(key, iv, ct):  # CVE-2014-3566 model
    pt = aes_cbc_decrypt_raw(key, iv, ct)
    return pt[-1] == 15                         # the ONLY byte ever examined
```

**Observed output** (sweeping all 256 values of one tampered ciphertext byte):

```
strict PKCS#7 oracle (ch05.it04 model): 2/256 guesses accepted -> [34, 51]
SSLv3 full-pad-block oracle (POODLE model): 1/256 guesses accepted -> [44]
hits per 256-guess sweep across 20 independent trials: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
mean hits: 1.00 (expected ~1.0, i.e. ~1-in-256)
```

That 1.00 matches the public record exactly: on average, an attacker only needs to make 256 SSL 3.0 requests to reveal one byte of encrypted data, and separately, the attack is reported as requiring 256 SSL 3.0 requests per recovered byte. The strict oracle's 2 hits (not the "clean" 1 you might expect) is the established **False-positive check** concept resurfacing: two of 256 random trailing-byte values happened to satisfy *some* valid `pad_len` by coincidence — this is why `ch05.it04` taught you to re-verify a hit by also perturbing a second byte before trusting it. [Wikipedia](https://en.wikipedia.org/wiki/POODLE)[arxiv](https://arxiv.org/pdf/2111.03859)

**Misconception — Predict → Refute → Repair.**

- **Predict:** "It's TLS/HTTPS-flavored, so if I corrupt the ciphertext the channel will reject it — encryption implies integrity."
- **Refute:** plain CBC has no MAC at all in the next worked example (Contrasting Cases, below) — tampered ciphertext is silently decrypted, parsed, and *acted on*, with zero error ever raised.
- **Repair:** confidentiality (what encryption buys you) and integrity/authenticity (what a MAC or AEAD tag buys you) are independent properties. SSLv3's flaw is a *half* case — it has a MAC, but the padding step that runs *before* the MAC check leaks a bit; a pure-CBC-no-MAC target leaks everything, unconditionally. **Unauthenticated IV and ciphertext tell**: whenever you can't find any code path that authenticates the full record (IV included) before trusting the decrypted output, assume malleability is live until proven otherwise.

### Contrasting Cases

**Case 1 — Oracle exists, coarse (CVE-2014-3566).** Signature: distinguishable survive/drop response; hit rate ≈ 1-in-256 per byte because only the terminal byte is checked. Selected attack: boundary-shifted single-byte oracle, not the full `ch05.it04` byte-sweep (that assumes every pad byte is checked — it isn't here).

**Case 2 — No oracle at all, direct forgery (Cryptopals Set 2, Challenge 16 — "CBC bitflipping attacks", a permanently archived, non-competitive practice set).** The server builds `...;userdata=<input>;...`, strips `;` and `=` from input at the application layer, encrypts with CBC, and later decrypts and does a plain substring check for `;admin=true;` — with no integrity check anywhere. This is the misconception-killer:

```
server never raises an error for this ciphertext -- it decrypts and parses unconditionally
tampered plaintext : b'comment1=cooking%20MCs;userdata=...corrupted-prev-block...;admin=true;AAAA;comment2=...'
is_admin flag now  : True
```

One XOR edit against the **sacrificial** preceding ciphertext block (established, `ch05.it04`) flips the target block's plaintext bits directly — no oracle, no 256 queries, one shot. The cost: the sacrificial block's own plaintext is now garbage, which is the standard trade-off, not a failure.

**Case 3 — brief refresh, not re-taught (`ch05.it05`).** IV reused as key: you don't need any padding behavior at all — you need two ciphertexts under an attacker-influenced IV and algebra on the recovered intermediate state. Spiral link only; full mechanism stays in `ch05.it05`.

**Non-example.** A modern endpoint negotiates AES-GCM (an AEAD mode). Any single-bit ciphertext change — anywhere, at any offset — fails the same authentication tag check uniformly, with no timing skew and no accept path. There is no padding to probe (GCM is a stream construction) and nothing to splice. **CBC attack selection** output here is: *none of ch05's techniques apply; this artifact is out of scope for this chapter.* Recognizing *when to stop looking* is as much the skill as recognizing when to start.

```mermaid
flowchart TD
    A["Ciphertext-handling target"] --> B{"Any distinguishable response to a tampered ciphertext? (error text / status code / timing / connection survival)"}
    B -- "no oracle, but you can write ciphertext and observe a parsed effect" --> C["Malleability bit-flip forgery (Case 2)"]
    B -- "no oracle, IV is attacker-supplied/reused as key material" --> G["IV-as-key recovery (ch05.it05)"]
    B -- "yes, a response difference exists" --> D{"How many padding bytes does the check actually examine?"}
    D -- "all pad_len bytes" --> E["Strict PKCS#7 oracle (ch05.it04)"]
    D -- "only the last byte / 'full block of padding' trick works" --> F["Coarse padding oracle, POODLE-class (this unit)"]
    B -- "uniform rejection everywhere, no skew (AEAD)" --> H["Out of scope -- not a CBC misuse"]
```

**Stop and re-triage if:** you modify padding bytes and get *zero* observable difference across 50+ trials, in error text, status code, byte-count, and timing alike. That is the Case-H signature (AEAD or a strict constant-time implementation) — stop running oracle code and go look for a different primitive. **Timebox: 90 minutes** from first artifact contact to a committed classification; if you're still undecided at 60 minutes, you're probably missing an instrumentation angle (proxy logs, timing harness), not missing cleverness.

### Exit Check (Unassisted Production)

> [!question] Mechanism recall  
> Why did the SSLv3 oracle need the *entire* final block to be padding, rather than just the last byte being a plausible length?
>
> [!check]- Answer & Why  
> Because SSLv3 never checks the content of the other 15 bytes — the only way to make the record look well-formed to a system that trusts the length blindly is to arrange for there to be nothing *else* in that block to be wrong about. If real plaintext occupied part of that block, the length byte could be "valid" while the block still obviously wasn't pure padding by any other check downstream — the attacker's splice specifically targets a block engineered to be padding-only.

> [!question] Discrimination  
> You have write access to a ciphertext blob in transit. Modifying it and resending never produces any error, status change, or timing difference you can detect — but you can independently observe, out-of-band, that a parsed field ("role") changed value after your edit. Which class applies, and which doesn't?
>
> [!check]- Answer & Why  
> Malleability bit-flip forgery (Case 2) applies — you have a direct write primitive with an observable plaintext-level effect and no oracle requirement. Padding oracle does **not** apply: that family needs a distinguishable *response to the server's own padding check*, which you've just established doesn't exist here. IV-as-key doesn't apply either, absent evidence of IV reuse.

> [!question] Novel transfer  
> A CTF service returns HTTP 403 for some tampered ciphertexts and HTTP 500 for others, with no visible error body, and the ratio across 256 trials of one tampered byte is roughly 1-in-1 (not 1-in-256) for a "valid-looking" result. Classify it.
>
> [!check]- Answer & Why  
> Distinct response types confirm an oracle (403 vs 500 is as usable as connection-survives vs connection-drops). But a 1-in-1 hit rate for 1 byte means almost every value is "accepted" — that's not POODLE's coarseness (1-in-256) and it's not strict PKCS#7 either (which should land near 1-in-128 to 1-in-256 depending on false positives). A near-100% acceptance rate usually means your oracle predicate is backwards, or you're reading the *wrong* response dimension — re-triage the instrumentation before trusting the classification.

> [!question] Spiral link  
> `ch04.it05` (ECB Detection Signature) and `ch03.it05` (Stream-Mode Detection Signature) each have their own "tell." Name the one-line tell for each of the three CBC-family detection signatures you now know, side by side.
>
> [!check]- Answer & Why  
> ECB: repeated identical ciphertext blocks under repeated identical plaintext blocks (no chaining at all). Stream-mode: keystream reuse across two messages under the same nonce/counter. CBC: no single tell — it branches on *what kind of response you get back* (oracle vs silent-accept vs uniform-reject), which is why this unit exists as a distinct decision procedure rather than a single pattern-match.

### Retention Anchors

- **Primitives:** oracle as a queryable function (any distinguishable response counts, not just error text); distinct error or timing response as the first fork; unauthenticated IV/ciphertext tell as the second.
- **Causal edge:** fewer bytes a check examines → fewer ways to false-positive → *lower*, not higher, oracle hit rate (SSLv3's 1-in-256 vs strict PKCS#7's richer-but-still-bounded false-positive rate).
- **Refuted misconception:** encryption (confidentiality) does not imply integrity; plain CBC and SSLv3's pre-MAC padding step both demonstrate silent acceptance of tampered ciphertext.
- **Decision procedure, kept lean:** oracle present? → check how many bytes it examines → no oracle but writable? → malleability → nothing moves at all? → out of scope.

Next: `ch06.it01` leaves CBC behind entirely for predictable-randomness attacks.
