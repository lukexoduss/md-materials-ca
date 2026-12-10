## Chapter 6 Synthesis: Chains and Timed Integration

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Raw bytes: read the head"] --> B{"Signature row fires?"}
  B -->|yes| O["Read layer order from the artifact"]
  B -->|no| C["Test alphabet and length rows"]
  C --> F["Fork: hex also fits the base64 alphabet"]
  F --> R["Rank candidates: length rule, alphabet, subset tightness, output printable ratio"]
  R --> V["Predict first, then run Magic and compare"]
  V -->|layer 1 disagrees| A
  R --> O
  O --> D["Decode one layer"]
  D --> I["Re-identify: new head or alphabet"]
  I -->|printable, no row, alphabet left| X["Keyed layer suspected: 256-key search"]
  X --> D
  I -->|bytes after logical end| E["Carve by length fields: chunk lengths, EOCD"]
  E --> O
  I -->|parser rejects or CRC bad| M["Minimal edit: one field, validate by parser"]
  M --> G["Oracle: flag regex or parser"]
  I --> L["Log depth, length, sha256 prefix"]
  L --> S{"Stop test"}
  S -->|new fingerprint| O
  S -->|oracle agrees| G
  S -->|budget spent or no fingerprint| T["Re-triage: restart from raw bytes, new hypothesis"]
  T --> A
```

### Side-by-Side Discrimination Table

| Pair (A vs B) | Use A when | Use B when | Failure mode if confused | Tell |
| --- | --- | --- | --- | --- |
| Signature row vs alphabet/length row | Magic bytes sit at offset 0 | All printable, no magic | Trusting the extension or the `file` verdict over the bytes | Head bytes decide; the name never does |
| Hex vs Base64 vs Base32 | Hex: only `[0-9a-f]` and even length. Base64: `A–Z a–z 0–9 + /`, length a multiple of 4. Base32: `A–Z 2–7`, length a multiple of 8, `=` pad | Base64 when the alphabet is wider than hex | `base64 -d` runs on hex because hex is always inside the base64 alphabet. Hex fits base32 only in a narrow case: uppercase, digits 2–7 only | A decoder that runs says it can run. The output says whether it should have |
| Decoder success vs fingerprint match | Fingerprint match on the output | Never accept "no error raised" | Stopping or continuing on a decoder that merely did not raise | Rank by length rule, alphabet, subset tightness, printable ratio of output |
| Readable result vs stop | Stop on a flag regex or parser agreement | Keep peeling on printable text that no row fires on, since hex, base32 and base64 layers are all printable | Quitting at the first readable layer | A readable layer still gets re-identified |
| Printable text, no row vs high-entropy residue | Printable and no row fires: stop and log | Entropy near 8 and no row fires: stop and log as unknown residue | Looping with no depth guard or entropy check | Both are stop conditions, not invitations to try more |
| Entropy near 8 vs short output | Long blob: entropy is informative | Short blob: entropy is capped (55 bytes cannot exceed about 5.78 bits) | A short bad branch passes the entropy check | Use printable ratio and signature rows on short outputs |
| Carve (S5) vs repair (S7) | Bytes follow the logical end given by chunk lengths or EOCD | Parser rejects or CRC is bad inside the logical file | Editing when you should copy out, or carving when a field is wrong | A failing CRC points at the changed field. Repair changes exactly one byte |
| Re-triage vs dig deeper | Two steps over budget, or a hypothesis dies: log and restart at S1 | Within budget and a new fingerprint appeared | Sunk-cost digging; treating re-triage as failure | The log row is the product of a dead branch |
| Hand decode vs tool verifier | You need understanding and a prediction on record | You want speed after predicting, using Magic or `binwalk` | Tool output taken as evidence of understanding; Magic printing output on a wrong guess | Disagreement on layer 1: stop and re-inspect with `xxd` |
| Flag regex hit vs parser agreement | Parser or fingerprint confirms the layer | A regex substring hit alone | The substring test fires on a container (a name or stored member) | Treat a bare hit as a candidate, not a pass |
| Table order vs proven order | Order read from this artifact | Never carry the table order as general law | Chains A and B used different orders with the same code | Order is read from the artifact, never assumed |

Depth limits differ by unit. [Inference] 12 is the generic peel-loop ceiling and 8 is the tighter re-triage trigger for ambiguous chains, so use the tighter limit when the chain has a fork.

### Interleaved Practice Set

> [!question] Problem 1: Which branch?  
> A blob is 434 characters of only `[0-9a-f]`. `base64 -d` exits non-zero but still writes bytes. A teammate says "it wrote bytes, so it's base64 with a damaged tail. Strip the last 2 characters and retry." Which branch applies, what is your evidence, and do you follow the teammate?

> [!check]- Answer & Why
>
> - **Branch:** hex. Do not follow the teammate.
> - **Evidence:**
>   - The alphabet is `[0-9a-f]` only, which is the tightest subset.
>   - The length is even (434 characters gives 217 bytes).
>   - 434 mod 4 = 2, so the base64 length rule fails.
>   - 434 mod 8 = 2, so base32 fails as well.
> - **Why bytes were written:** `base64 -d` printed partial output because hex sits inside the base64 alphabet. That shows the decoder can run. It does not show it should have.
> - **Next step:** decode as hex and re-identify the head. The fingerprint is the oracle, not the exit status of the first tool. Expected: 217 bytes. Log Observed before relying on it.
> - **Units blended:** alphabet/length rows, hex-in-base64 fork, success equals fingerprint.

> [!question] Problem 2: Order from the artifact  
> Two solvers get `synt%7Bcrry%7D`. Solver A applies ROT13, then percent-decodes. Solver B percent-decodes, then applies ROT13. Predict both outputs. Which order is right, what in the artifact tells you, and what do you do before running Magic?

> [!check]- Answer & Why
>
> - **Solver A:** ROT13 turns the `B` in `%7B` into `O` and `D` into `Q`, giving `flag%7Opeel%7Q`. The escape is corrupted, so percent-decoding fails or leaves `%7O` literal.
> - **Solver B:** percent-decoding gives `synt{crry}`. ROT13 then gives `flag{peel}`. B is right.
> - **Evidence from the artifact:** the `%7B` and `%7D` escapes are intact, so the percent layer is outermost. `synt` is ROT13 of the known prefix `flag`.
> - **Before Magic:** write your predicted order and layer 1 in the predict-then-verify log. If Magic disagrees on layer 1, stop and re-inspect with `xxd`.
> - **Status:** hand-derived. Run it and record Observed.
> - **Units blended:** ordering and backtracking, tools as verifiers, peel loop logging.

> [!question] Problem 3: Entropy and budget  
> At depth 6 you have a 55-byte output. Shannon entropy reads 5.7 bits per byte and no table row fires. A teammate says "not near 8, so it's structured, keep peeling." You are at 31 decoder calls and 12 minutes without a new fingerprint. What do you do?

> [!check]- Answer & Why
>
> - **Stop and re-triage.** The budget trigger (30 decoder calls, or 10 minutes without a new fingerprint) has already fired, whatever the depth.
> - **The entropy claim is wrong.** 55 bytes cap entropy at log2(55), about 5.78 bits. A reading of 5.7 is almost the maximum, so nearly every byte is distinct. That fits an unknown residue and is not evidence of structure. The "near 8" stop rule cannot fire on a short blob, so entropy alone can pass a bad branch.
> - **Action:**
>   - Compute the printable ratio and check for a signature row.
>   - Log depth, length and a sha256 prefix.
>   - Restart from raw bytes with a new hypothesis. For example, if an earlier layer left its alphabet, consider a keyed layer with a 256-key search.
> - **Units blended:** stop conditions, short-output entropy cap, timed re-triage.

> [!question] Problem 4: Wrong extension, bad CRC, extra tail  
> `notes.txt` starts with `89 50 4E 47 0D 0A 1A 08`. Your parser rejects a chunk with a CRC mismatch, and bytes follow the logical end of the file. Name the branches in order, what each one changes, and when you stop.

> [!check]- Answer & Why
>
> - **S6:** magic at offset 0 beats the extension and the `file` verdict, so treat the file as its real type (a PNG-style container). Peel and re-run S1 on anything inside it.
> - **S5:** use the chunk lengths to find the logical end, then carve the bytes after it into their own blob and re-identify them as a fresh peel with its own depth log. Carving copies bytes out and changes nothing.
> - **S7:** the failed CRC points at the changed field. Edit the fewest bytes, here exactly one, and validate with the parser. "Looks fine" is not validation.
> - **Order:** [Inference] do the non-destructive carve before the edit, so the original bytes stay intact for a retrace.
> - **Stop:** when the parser accepts the repaired file, or when the budget trigger forces re-triage.
> - **Units blended:** type lives in bytes, logical vs physical end, minimal repair.

### Novel Transfer Challenge

> [!question] Unfamiliar artifact: `relay.dat`  
> `relay.dat` is 1,360 characters of only `[0-9a-f]`.
>
> - A teammate runs `base64 -d`. It exits 0 and writes 1,020 bytes, none of them printable.
> - You hex-decode instead and get 680 printable bytes from `A–Z a–z 0–9 + /`, with no `=`, beginning `UEsD`.
> - Base64-decoding that gives 510 bytes beginning `50 4B 03 04`.
> - The parser's logical end (the EOCD) falls 40 bytes short of the physical end. Those 40 trailing characters are `A–Z 2–7` with `=` padding.
> - `grep -a` finds a flag-shaped string in a stored member name at that layer.
>
> Give your dispatch order and predictions before any command, the stop conditions you write down first, what you do with the 40 bytes, and whether the grep hit ends the run.

> [!check]- Answer & Why
>
> - **Layer 1 (predict before running):** hex.
>   - 1,360 is even and the alphabet is the tight subset `[0-9a-f]`.
>   - `base64 -d` runs because 1,360 is a multiple of 4, but its output is unrecognisable (no fingerprint, nothing printable). That shows the decoder could run and should not have.
> - **Layers 2 and 3:**
>   - `UEsD` is how base64 renders `PK\x03\x04`, so layer 2 is base64 (680 is a multiple of 4, and 680 characters give 510 bytes).
>   - Layer 3 has magic at offset 0, so S6 applies: the type comes from the bytes. Re-identify and log depth, length and a sha256 prefix at each layer. Expected values are not results until Observed is logged.
> - **Stop conditions, written before the first command:**
>   - Stop at 30 decoder calls, at depth beyond the tighter limit (8 here, because the chain forked), or after 10 minutes with no new fingerprint. Then restart from raw bytes with a new hypothesis.
>   - Stop on printable text with no row firing, or on entropy near 8 with no row firing.
>   - A novice timebox for a chain like this is about 10 minutes once you rank candidates by habit.
> - **The 40 trailing bytes (S5):**
>   - Carve them out by the EOCD's logical end.
>   - Re-identify them as a separate blob. `A–Z 2–7`, length 40 (a multiple of 8) and `=` padding match base32, so peel one layer and re-identify.
> - **The grep hit:** it does not end the run.
>   - The flag test is a substring test and can fire on a container (here, a stored member name).
>   - Success is a parser or fingerprint agreement on the content. Log the hit as a candidate.
>   - The carved tail is still unexplained, so keep going until the oracle agrees.
> - **Tool use:** log your hand prediction first, then run Magic or `binwalk` as a verifier. If layer 1 disagrees, re-inspect with `xxd`. Tool output is not evidence of understanding.
> - **Export to CTF 02/03/04/08:** identify by bytes, peel layers, repair minimal bytes, stop by the oracle.
