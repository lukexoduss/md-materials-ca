## Tools as Verifiers: CyberChef Magic Audit

### Advance Organizer

**Where you are.** Chapter 6 (Chains and Timed Integration), unit 27 of 29. You can already peel layers in a loop (ch06.it01: identify, decode, re-identify) and back out of a wrong guess (ch06.it02). Both skills were done by hand, with `xxd`, `strings` and short Python.

**The problem this unit solves.** CyberChef is a free, open-source web tool that chains decoding steps ("operations") into a "recipe". Its **Magic** operation tries many decoders on your input and suggests which ones make the output look like something. It is fast, and it is dangerous for a beginner. If you paste an unknown blob into Magic first, you get an answer without having fingerprinted anything. That is the *fluency illusion*: the answer feels understood because it appeared quickly.

**The rule for this unit: the tool verifies or speeds up decodes you already understand.** It never goes first.

**Tool label.** CyberChef is free (Apache 2.0). Run it offline from a GitHub release: download the zip from `github.com/gchq/CyberChef/releases`, unzip it, and open the HTML file in a browser. Record the release tag you used. Secondary sources report v11.5.0 from 18 Sep 2026 [Unverified: I could not confirm this against the official releases page].

**Timebox: 40 minutes** for a novice. Stop and re-triage if your prediction and Magic disagree on layer 1. Re-inspect with `xxd` *before* deciding who is wrong.

> [!question] Entry Prediction  
> Below is the first line of a real retired challenge, DawgCTF 2020 "Onion" (a 100 MB file of nested encodings; this is the prefix quoted in a public writeup). Before running anything, write down what layer 1 is and how long its output will be.
>
> `4e4755304e7a55314d7a41305a5464684e54557a4d54526b4e3245304d544d774e5745314e4459304e6a67305a5455304e`

> [!check]- Answer & Why  
> **Layer 1 is hex, and the output is 49 bytes.**
>
> - The string is 98 characters long, which is even, and every character is in `[0-9a-f]`. That is the hex fingerprint.
> - Hex uses 2 characters per byte, so 98 characters give $98/2 = 49$ bytes.
> - This string is also made only of base64 alphabet characters, so a base64 reading is possible. The real test is whether the output is meaningful, and the next sections do that test.

### Concrete-to-Abstract Model

**Concrete: the real layers.** These are measured, not estimated. They come from my peel script, run in a container (Ubuntu 24.04.5, Python 3.12.3). That is not your Debian or Kali lab image. The code is plain standard library, so I expect the same output there [Inference]. Confirm it with `dpkg -s python3` and record the version.

```bash
python3 /tmp/peel.py     # the script is reproduced in the next section
```

```text
layer 1: len= 98 printable-ratio {'hex': 1.0, 'b64': 0.14} -> hex
layer 2: len= 49 printable-ratio {'hex': None, 'b64': 1.0} -> b64
layer 3: len= 36 printable-ratio {'hex': 1.0, 'b64': 0.15} -> hex
layer 4: len= 18 printable-ratio {'hex': None, 'b64': 1.0} -> b64
layer 5: len= 12 printable-ratio {'hex': 1.0, 'b64': 0.11} -> hex
```

**Representational: the structure.**

```mermaid
flowchart LR
  P["Predict: write recipe + expected length per layer"] --> H["Hand decode (xxd / python)"]
  H --> T["Run the tool: your recipe, then Magic"]
  T --> D{"Intermediate bytes at each layer identical?"}
  D -- yes --> L["Log: prediction score, hand time, tool time"]
  D -- "no, layer 1" --> R["Stop. Re-run xxd on the blob. Decide who is wrong."]
  D -- "no, later layer" --> R2["Diff the first differing layer"]
```

**Abstract: the invariant.** A decode is *understood* when you can predict each layer's type and length before running anything. Lengths follow fixed rules:

- Hex halves the length: $n \to n/2$.
- Base64 multiplies by three quarters: $n \to 3n/4$, minus any padding.

Magic is a **heuristic search**. It tries decoders and scores the outputs, so it can confirm a prediction. It cannot tell you why the answer is right.

### Worked → Faded Practice + Misconception Repair

**Worked example, with the decision shown.** The first 3 layers of the Onion prefix:

| Layer | Artifact that triggers the choice | Rejected alternative | Why rejected |
| --- | --- | --- | --- |
| 1 | 98 chars, even, all `[0-9a-f]` | Base64 | Reading it as base64 needs `==` that was never there. The output starts `e1ee3be79df4…`, and its printable ratio is 0.14 |
| 2 | 49 chars, odd, `[A-Za-z0-9]` only | Hex | An odd length cannot be hex |
| 3 | 36 chars, even, all `[0-9a-f]`, and 36 is a multiple of 4 | Base64 | **Both readings are legal.** Hex gives printable ratio 1.0 and base64 gives 0.15. The output decides |

Layer 3 is a failed path. The wrong hypothesis is "valid alphabet and length means base64". The evidence that kills it is the 0.15 printable ratio. This is the misconception behind trusting a fingerprint without checking the output.

The peel script, so the table is reproducible:

```python
import base64, binascii, re
s = b"4e4755304e7a55314d7a41305a5464684e54557a4d54526b4e3245304d544d774e5745314e4459304e6a67305a5455304e"
def printable(b): return sum(0x20 <= c <= 0x7e for c in b) / max(len(b), 1)
def as_hex(t):
    t = t[: len(t) // 2 * 2]
    return binascii.unhexlify(t) if re.fullmatch(rb'[0-9a-fA-F]*', t) else None
def as_b64(t):
    t = t[: len(t) // 4 * 4]            # excerpt is cut mid-group: drop the partial group
    return base64.b64decode(t) if re.fullmatch(rb'[A-Za-z0-9+/]*', t) else None
for layer in range(1, 6):
    cands = {n: f(s) for n, f in (("hex", as_hex), ("b64", as_b64))}
    row = {n: (None if v is None else round(printable(v), 2)) for n, v in cands.items()}
    best = max((n for n in cands if cands[n] is not None), key=lambda n: printable(cands[n]))
    print(f"layer {layer}: len={len(s):>3} printable-ratio {row} -> {best}")
    s = cands[best]
```

The `// 4 * 4` trim exists only because the public excerpt is cut mid-group. A whole file would not need it.

**The audit step you run yourself.** I have not run Magic, so I show no Magic output. In CyberChef, do this:

1. Paste the 98-character line.
2. Build your own recipe with `From Hex`, `From Base64`, `From Hex`.
3. Compare each intermediate with the table above.
4. Only then add `Magic` as a separate recipe and note what it suggests.

Magic has a **Depth** argument. Check its help text in your release. If your chain is longer than Depth, a single run cannot finish it [Inference from the argument's description].

> [!question] Faded Step  
> Public writeup, USC CTF Fall (a finished event; the exact date is [Unverified]). The blob is `Q3liMHJne01jQ2FydGh5fSA=`. Using only the fingerprint rules, predict (a) the encoding, (b) the decoded byte count, and (c) whether you expect the last byte to be printable.

> [!check]- Answer & Why  
> **(a)** Base64. The alphabet is `[A-Za-z0-9]`, the length is 24 (a multiple of 4), and it ends in one `=`.
>
> **(b)** 17 bytes. There are 6 groups of 4 characters. Five full groups give 15 bytes. The last group has one pad character, so it gives 2 bytes. $15 + 2 = 17$. One `=` means the input length was $\equiv 2 \pmod 3$.
>
> **(c)** The last byte is `0x20`, a space, so it is printable.
>
> **Observed** (Ubuntu 24.04.5, `xxd 2:9.1.0016-1ubuntu7.20`, from `printf '%s' 'Q3li…SA=' | base64 -d | xxd`):
>
> 
>
```text
00000000: 4379 6230 7267 7b4d 6343 6172 7468 797d  Cyb0rg{McCarthy}
00000010: 20
```
>
> The flag-format regex stops the loop at `Cyb0rg{…}`. The trailing space is real. A tool that trims whitespace would hide it from you. That is one reason to look at the bytes.
>
> The writeup says the original was encoded twice, and I only have the inner layer here. The "two Base64 layers" claim is therefore unverified in this unit.

**Misconception repair.**

- **"If Magic solves it, I understand the decode."** Not so. The Onion layer 3 string accepts two decoders, and only the output separates them. A tool that picks one for you removes exactly the decision you are training. If you can't say why hex beat base64 there, you didn't understand the layer.
- **"Magic is more reliable than manual fingerprinting."** Not so. Magic can fail when:
  - the chain is longer than its depth;
  - the alphabet is ambiguous (hex is also a legal base64 alphabet, as in the Onion layers);
  - a layer is keyed, so no keyless decoder can score a result [Inference].

  The risky habit is trusting Magic's top suggestion without checking the intermediate bytes.

**Hand-vs-tool speed ledger.** Fill this in across the whole arc. Don't skip the "why" column, because it is where the learning is.

| Encoding | Hand method | Hand time | CyberChef recipe | Tool time | Faster? Why? |
| --- | --- | --- | --- | --- | --- |
| Hex (Onion L1) | `bytes.fromhex` | ___ | `From Hex` | ___ | ___ |
| Base64 (Onion L2) | `base64.b64decode` | ___ | `From Base64` | ___ | ___ |
| ROT13 (see note) | `tr 'A-Za-z' 'N-ZA-Mn-za-m'` | ___ | `ROT13` | ___ | ___ |
| Base32, XOR, gzip | your own retired sample | ___ | ___ | ___ | ___ |

ROT13 note: the ciphertext `cvpbPGS{abg_gbb_onq_bs_n_ceboyrz}` is recalled from picoCTF 2019 "13" [Unverified: not re-fetched this session]. The `tr` command above decodes it to `picoCTF{not_too_bad_of_a_problem}`. That output matches the flag format, which is the check.

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Continue the peel  
> Layer 3 of the Onion prefix is `NGU0NzU1MzA0ZTdhNT` (18 characters). With no tool, write the next two layers (type and result) and say what the 18 → 12 change tells you.

> [!check]- Answer & Why
>
> - 18 characters is not a multiple of 4. The excerpt is cut, so drop the partial group and keep 16 characters. The alphabet is base64, so decode.
> - 16 base64 characters give $16 \times 3/4 = 12$ bytes, namely `4e4755304e7a`.
> - That is 12 characters of `[0-9a-f]`, so it is hex. It decodes to 6 bytes, `NGU0Nz`.
> - The shrink at each step (hex ÷2, base64 ×3/4) is your length-prediction check. A step that does not shrink this way is the signal to re-inspect with `xxd`.

> [!question] Exit Check 2: Transfer  
> A writeup of picoCTF 2026 "multicode" reports that Magic found the stack `From Base64 → From Hex → URL Decode → ROT13`. The writeup does not publish the input, so I can't reproduce it here. You get an unknown blob from a similar challenge. Name your first move, one situation where Magic fails, and what you do when your prediction and Magic disagree on layer 1.

> [!check]- Answer & Why
>
> - **First move:** fingerprint it by hand (alphabet, length, `xxd` head) and write a recipe and expected lengths *before* using Magic.
> - **A failure case:** the real chain is longer than Magic's depth, or a layer is keyed so nothing keyless scores it.
> - **On a layer-1 disagreement:** stop, re-run `xxd` on the raw bytes, and decide who is wrong from the evidence. A tool being confident is not evidence.
> - Using the tool as a verifier rather than an oracle is what the unit's decision rule requires.

### Retention Anchors

- **Primitives:** Magic is a heuristic search. A predict-then-verify log scores your prediction before the tool runs. The speed ledger records hand time against tool time for every encoding.
- **Causal edges:** an ambiguous fingerprint (hex is also a legal base64 alphabet) needs output evidence to resolve it. A prediction made before the tool gives the tool something to be checked against.
- **Boundary conditions:** Magic can fail when the chain exceeds its depth, the alphabet is ambiguous, or a layer is keyed. If your prediction and Magic disagree on layer 1, stop and re-inspect with `xxd` first.
- **Provenance:** every real artifact here comes from a public writeup of a finished event. Only the commands I actually ran have their output shown. Anything I did not run, including Magic itself, is for you to run and record.
