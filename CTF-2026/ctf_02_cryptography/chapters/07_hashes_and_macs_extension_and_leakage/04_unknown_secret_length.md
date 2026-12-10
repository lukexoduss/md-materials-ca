## Unknown Secret Length

### Advance Organizer

**Goal.** You are handed a live or local verifier that accepts `(message, tag)` pairs and a single genuine example of a message it will accept. You know the hashing primitive (identifiable from tag length — 32 hex chars = MD5, 40 = SHA1) and you know, from the misuse class, that `tag = Hash(secret || message)`. What you do **not** know is `len(secret)` — only a rough upper bound, or nothing at all. The task is to recover a working forged `(message', tag')` pair **by driving the live oracle**, not by reading the secret off disk, and to do it with your own length-extension code from scratch — no `hashpump`, no wrapper CLI.

**One-sentence refreshers:**

- **ch07.it03 (Length Extension, known length):** given `Hash(secret||m)`, `len(secret||m)`, and any `m'`, you can compute `Hash(secret||m||pad||m')` by reloading the digest as the hash's internal chaining state and continuing compression — without ever seeing `secret`.
- **ch00.it08 (Driving an Oracle):** when you can't read a secret directly, you can still learn facts about it by sending crafted queries and reading a binary accept/reject signal back, one query at a time.
- **HTTP basics:** a request carries a method, a path, and parameters; the server's status code (200 vs 403/401) is itself data you can read programmatically.

**When this procedure applies — the detection step.** Reach for this unit, not ch07.it03 alone, when your artifact inventory looks like this:

| Category | What you have |
| --- | --- |
| Primitive | A Merkle–Damgård hash (MD5/SHA1/SHA256 — identified by tag length) |
| Misuse class | `tag = Hash(secret || message)` used as a MAC (secret-prefix construction) |
| Public | One captured `(message, tag)` pair; the hash algorithm |
| Secret | The exact byte value of `secret` **and** its exact length |
| Attacker-controlled | Arbitrary bytes appended after the captured message |
| Observable leak | An oracle that returns accept/reject for a resubmitted request |

If `len(secret)` were given to you — in a header, a config dump, a doc that states it in bytes — you'd stop here and go straight to ch07.it03's primitive. This unit is for the far more common case: you only have a bound, or no bound at all.

> [!question] Entry Prediction  
> You adapt your ch07.it03 forge code unchanged. You guess `secret_len = 16` (a number you remember from a similar write-up) and send the forged request. The oracle returns 403. Does this tell you length extension doesn't apply to this target?

> [!check]- Answer & Why  
> No — it tells you only that **16 is the wrong length**, nothing about whether the technique is sound. The forged body's glue padding (the `0x80`, zero run, and 8-byte length field) is computed from `len(secret) + len(message)`. If your guessed length is wrong, the padding bytes land in the wrong place, the continued hash state diverges, and the tag won't match — even though the primitive and misuse class are both exactly right. The only thing a single rejection falsifies is one guess. You'll see this exact failure mode reproduced with real numbers in Boundary Conditions below, and the fix (widen the window, don't abandon the attack) killing the misconception outright.

### Conceptual Why + Worked Example

#### Why the loop works

The glue padding Merkle–Damgård hashes append is a function of **total length only** — not content. For a guessed length $g$, padded total $= g + \text{len(message)}$, and exactly one value of $g$ in your search window equals the server's true `len(secret)`. Every other guess produces padding bytes that don't match what the real verifier computed, so the continued digest diverges and the tag mismatches. This turns an unknown integer into something you can **sweep**: for each candidate $g$, build the ch07.it03 forgery as if $g$ were correct, and let the oracle's status code tell you whether it was. This is "Driving an Oracle" (ch00.it08) applied to a single hidden integer instead of a hidden string — a **length guessing loop**: iterate candidate secret lengths, forging a full continuation for each, and treat the first ACCEPT as ground truth.

#### The real-world anchor: Flickr, 2009

This exact misuse class — `api_sig = MD5(shared_secret || sorted_params)` as the entire authentication check on Flickr's API — was broken by Thai Duong and Juliano Rizzo, who published it on September 28, 2009. Flickr issued each API key an 8-byte shared secret that was prepended to the sorted, concatenated request parameters before hashing. Duong and Rizzo's write-up explicitly built the length-extension forgery as a login-URL attack, and in their case they didn't have to run a guessing loop at all — they stated they could assume the secret's length directly from Flickr's own API documentation. They also hit the same transport snag you will: the required padding bytes are non-alphanumeric and always include null bytes, which is annoying to carry inside a request, and Flickr's own suggested short-term mitigation afterward was to reject any API call containing a 0x80 or 0x00 byte. The advisory also named several other services built on the same architecture — DivShare, iContact, Mindmeister, Myxer, Remember The Milk, Scribd, Vimeo, Voxel, Wizehive, and Zooomr — services whose documentation would not necessarily hand you an exact byte count the way Flickr's did. That gap — known construction, undocumented exact length — is exactly what the guessing loop is for, and it's the scenario this unit's lab reconstructs locally. [Flickr's API Signature Forgery Vulnerability +4](https://vnhacker.blogspot.com/2009/09/flickrs-api-signature-forgery.html)

#### Building the lab (do not attack a live service)

Flickr's endpoint was fixed years ago and is not a legitimate target; the architecture is, so we rebuild it as a local verifier. Base image: Debian 12 (bookworm), `python3` (stdlib only: `struct`, `hashlib` for test-vector checks, `http.server`, `socketserver`, `urllib.request`) — reproduced below on CPython 3.12.3; stdlib-only code behaves identically on 3.11.2.

**Step 1 — reuse, don't rebuild, the ch07.it03 primitive.** You already have a from-scratch MD5 (state tuple, 64-round compressor, glue-padding function) verified against `hashlib` test vectors in that unit. Reload it:

```python
# md5_prim.py (from ch07.it03) — self-test, run once per session
import hashlib
for t in [b"", b"abc", b"a"*55, b"a"*56, b"a"*64]:
    assert md5_from_scratch(t).hex() == hashlib.md5(t).hexdigest()
print("test vectors: all match")
```

Observed output: `test vectors: all match`.

**Step 2 — stand up the oracle.** A loopback HTTP server holds a secret of **random, hidden length** inside a documented bound (`<= 16 bytes`, mirroring the kind of bound real API docs give without stating the exact value), exposes `/legit` (returns one captured message+tag — standing in for a sniffed login URL) and `/verify?m=<hex>&s=<hex>` (200 = accept, 403 = reject).

**Step 3 — cheapest falsifying test, before spending the whole query budget.** Confirm the oracle actually checks what you think it checks, with two queries:

```
resend untouched legit pair -> 200 (expect 200: confirms oracle checks what we think it checks)
same message, garbage tag  -> 403 (expect 403: confirms oracle isn't always-accept)
```

Both held in the real run. If either had failed, you'd re-triage your transport or your assumption about the misuse class before touching the loop at all.

**Step 4 — binary-safe request encoding (new concept).** The glue padding always contains a `0x80` byte and usually several `0x00` bytes. Splicing those raw into a URL doesn't degrade gracefully — it throws, at the client:

```
naive raw-byte URL failed with: InvalidURL - URL can't contain control characters.
'/verify?m=api_key=44fefa0&...read\x80\x00\x00...\x00&perms=delete&s=deadbeef'
(found at least '\x00')
```

That's a genuine `urllib.error.InvalidURL` from a real attempt, not a hypothetical. The fix used throughout this unit's lab: hex-encode the **entire** forged body as one opaque parameter and have the oracle `bytes.fromhex()` it server-side, so no raw control byte ever touches the request line. (Flickr's own attackers instead repurposed the padding bytes as the *value* of an ignored parameter — a cleverer, scheme-specific trick; hex-encoding is the general-purpose version that works regardless of what the target's parser tolerates.)

**Step 5 — the length-guessing loop itself:**

```python
for guess in range(0, BOUND_MAX + 1):
    total_guess = guess + len(message)
    padded_len_guess = total_guess + len(md5_glue_pad(total_guess))
    forged_body = message + md5_glue_pad(total_guess) + EXTRA
    forged_mac = md5_continue(known_digest, padded_len_guess, EXTRA).hex()
    status, _ = http_get(f"/verify?m={forged_body.hex()}&s={forged_mac}")
    if status == 200:
        found_len = guess
        break
```

```mermaid
flowchart TD
    A[Capture one legit message+tag via /legit] --> B[guess = 0]
    B --> C[Build glue padding for guessed total length]
    C --> D[Reload tag as MD state, append EXTRA + new padding]
    D --> E[Hex-encode forged body, query oracle]
    E --> F{200 or 403?}
    F -- 403 reject --> G{guess < bound?}
    G -- yes --> H[guess += 1]
    H --> C
    G -- no, window exhausted --> I[Widen window — do NOT conclude the attack fails]
    F -- 200 accept --> J[guess == true secret length; forged request executes]
```

**Step 6 — run it.** Observed, real output (secret length is randomized each run — yours will differ in value, not in mechanism):

```
[attacker] captured message (49 bytes) and its MAC: 77708bced6061ac1137b7bb18447e9d6
[attacker] guess secret_len= 0  http=403 reject
...
[attacker] guess secret_len=10  http=403 reject
[attacker] guess secret_len=11  http=200 ACCEPT

[attacker] secret length recovered by trial: 11 bytes
[attacker] queries spent against the oracle : 12
[lab]      ground truth secret length        : 11 bytes (never read by attacker.py)
```

12 oracle queries recovered an 11-byte secret length with zero knowledge of the secret's bytes — and the forged `EXTRA` (`&perms=delete`) is now part of a tag-verified request.

### Faded Example

Same misuse class, a different context — modeled on the generic Flickr-copycat architecture the original advisory named, not on Flickr itself: a message `user_id=8842&action=export&scope=read_only`, a documented bound of 16 bytes, and your job is to upgrade `scope=read_only` to `scope=read_write`. Four lines are blanked out:

```python
for guess in range(0, BOUND_MAX + 1):
    total_guess = ____________________________________                 # FILL 1
    padded_len_guess = total_guess + len(md5_glue_pad(total_guess))
    forged_body = ____________________________________                 # FILL 2
    forged_mac = ____________________________________.hex()            # FILL 3
    status, _ = http_get(f"____________________________________")      # FILL 4
    print(f"  guess={guess:2d} -> http {status}")
    if status == 200:
        found = guess
        break
```

> [!question] What goes in FILL 1 through FILL 4?

> [!check]- Answer & Why
>
> - **FILL 1:** `guess + len(message)` — the quantity the padding formula is a function of is the *guessed total*, not the guess alone.
> - **FILL 2:** `message + md5_glue_pad(total_guess) + EXTRA` — the forged body is the real message, the glue padding for the guessed total, then the attacker's addition.
> - **FILL 3:** `md5_continue(known_digest, padded_len_guess, EXTRA)` — reload the captured tag as state, continue from the guessed padded length, feed only `EXTRA` plus its own trailing padding (handled inside `md5_continue`).
> - **FILL 4:** `/verify?m={forged_body.hex()}&s={forged_mac}` — hex-encode the whole body; the raw bytes would throw at the client, as shown in Step 4 above.
>
> Run with these filled in, the real lab produced:
>
> 
>
```
  guess= 0 -> http 403
  guess= 1 -> http 403
  guess= 2 -> http 403
  guess= 3 -> http 403
  guess= 4 -> http 403
  guess= 5 -> http 403
  guess= 6 -> http 200
recovered secret length: 6
ground truth            : 6
```

### Boundary Conditions & Failure Modes

**Killing the "rejection means it doesn't apply" misconception, with real data.** Point the loop at an oracle whose true secret is 20 bytes, but trust the documented bound of 16:

```
[attacker] Pass 1 - trusting the documented bound (0..16):
[attacker]   result: all 17 guesses REJECTED
[attacker] Pass 2 - widening the window (17..32) instead of concluding the technique failed:
[attacker]   result: accepted at len=20
```

17 straight rejections, then acceptance on the very next pass — the primitive and misuse class were correct the entire time; only the search window was wrong. **Re-triage trigger:** if every guess inside your current window rejects, do not conclude length extension is inapplicable. Re-run the two cheapest-falsifying-test probes first (rules out an encoding or transport regression); if those still pass, widen the window — real secrets this short rarely exceed one hash block (64 bytes for MD5/SHA1), so `0..64` is a safe, cheap ceiling even with zero documentation. **Timebox:** a novice should budget about 15 minutes to adapt the ch07.it03 forge function into the loop and get a first run executing, and re-triage (don't just keep widening blindly) if 64 straight rejections pass that timebox.

**Where this breaks for structural reasons, not guessing-window reasons:**

- **Secret appended, not prepended** (`Hash(message || secret)`). The advisory itself notes some sites used this order specifically because it isn't vulnerable to this forgery — extending the message doesn't let you extend past a secret you'd have to place *after* your own appended bytes.
- **A different MAC construction entirely.** The long-term fix the advisory recommended moves off raw secret-prefix hashing; why that specific construction resists this exact attack is outside this unit's scope.
- **Rate-limited or logged oracles.** Query accounting matters here: each guess is one query, so an aggressively rate-limited target makes a 64-guess sweep expensive — budget for it, and stop at the first ACCEPT rather than continuing to "confirm."

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted: You have one captured `(message, tag)` pair against an MD5-based verifier. The target's docs say "shared secret, legacy format." No byte count is given anywhere. Write the guess range you'd start with and justify it in one sentence before writing any code.

> [!check]- Answer & Why  
> Start with `0..64` (one full MD5 block). With zero documentation, that's the cheapest ceiling that still covers the overwhelming majority of real-world shared secrets, keeps the oracle query count bounded and reportable, and gives you a concrete re-triage signal (all 65 reject → re-run the cheapest falsifying test, then widen past one block) rather than guessing an arbitrary number from memory, as in the Entry Prediction's wrong move.

> [!question] Transfer: The verifier now returns tags that are 40 hex characters long instead of 32, everything else about the setup is unchanged. What, concretely, changes in your loop, and what does not?  
> [!check]- Answer & Why  
> What changes: the underlying compression primitive and its glue-padding details belong to a different Merkle–Damgård hash (identified purely from tag length, per the detection table above) — you'd swap in that hash's from-scratch compressor and continuation function, built the same way ch07.it03 built MD5's. What does **not** change: the length guessing loop, the oracle-driving structure, the cheapest falsifying test, and the binary-safe hex encoding — all four are properties of the secret-prefix misuse class and the HTTP transport, not of which specific hash sits underneath it.

### Retention Anchors

- **Decision trigger:** `tag = Hash(secret||message)` + one captured pair + *no* exact secret length → known-length forgery (ch07.it03) wrapped in a guess loop driven against an oracle (ch00.it08), not a new primitive.
- **Invariant:** glue padding is a function of the *guessed total* length (`secret_len_guess + len(message)`), never of the guess or the message length alone — get this wrong and every forgery in the loop will fail regardless of how correct the hash code is.
- **Common error traps:** sending raw padding bytes instead of hex-encoding the whole forged body; treating one rejected guess as proof the technique fails; forgetting the two-probe cheapest falsifying test before trusting the loop's silence; not tracking queries spent, especially against a rate-limited target.
- **Mental model anchor:** Flickr, 2009 — same construction, same primitive, but Duong and Rizzo got the exact secret length for free from documentation. The guessing loop is what you build the day a target doesn't hand you that for free — which, per their own advisory's list of copycat services, is most of them.
- **Ahead:** ch07.it05 looks at what the verifier's *comparison step itself* — not the hash construction — can leak.
