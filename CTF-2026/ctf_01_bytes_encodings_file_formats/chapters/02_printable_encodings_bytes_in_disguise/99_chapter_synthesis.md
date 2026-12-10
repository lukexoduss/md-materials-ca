## Chapter 2 Synthesis: Printable Encodings: Bytes in Disguise

### Cross-Unit Mental Model Map

```mermaid
graph TD
  A["Bytes: 8 bits each"] --> B["Hex: 2 chars per byte, so even length"]
  A --> C["Regroup bits: k bits per character"]
  A --> T["Text bytes: letters and punctuation"]

  B --> K["Percent-encoding: percent sign plus hex pair, only for bytes that need escaping"]
  K -->|"percent sign is the escape marker"| K2["A literal percent sign must be written as 25 after a percent sign"]

  C --> D["Base64: k = 6, 3 bytes to 4 chars"]
  C --> E["Base32: k = 5, 5 bytes to 8 chars"]
  C --> F["Block size = lcm of 8 and k"]
  F -->|"leftover bytes set"| G["Padding count records input length remainder"]
  G --> I["Fingerprint = alphabet + length + padding"]

  B -->|"hex digits are a subset of base64 alphabet"| H["Overlap: a wrong decoder can succeed silently"]
  D --> H
  E --> H
  H -->|"forces"| J["Check hex first, then log every fingerprint that fits"]
  I --> J

  T --> L["ROT13: keyless, letters only, self-inverse"]
  A --> M["Single-byte XOR: keyed, 256 possible keys"]
  M -->|"relabels byte values"| N["Entropy unchanged, so use a crib or a plaintext score"]

  J --> P["Decode once, then re-inspect"]
  L --> P
  N --> P
  P --> Q["Verify by meaning, never by no error"]
  Q -->|"no fit and no crib"| R["Re-triage, then escalate to a labelled free tool"]
```

Read the map from top to bottom. Every encoding starts as bytes, then either regroups the bits (hex, base64, base32), escapes selected bytes (percent-encoding), or relabels the bytes (ROT13, XOR). The overlap between alphabets is why a fingerprint can fit more than one encoding, and why the verification step is "does it mean something?" and not "did the tool complain?".

### Side-by-Side Discrimination Table

**Table 1: What each form looks like and how it fails**

| Form | Fingerprint | Length rule | Reverse it with | Classic failure mode |
| --- | --- | --- | --- | --- |
| Hex | Only `[0-9a-fA-F]` | Even, output is 2n chars | Hex decode, by hand on short strings | Odd length means truncated or prefixed. A base64 decoder accepts hex and returns garbage. |
| Percent-encoding | `%` followed by two hex digits, mixed with plain text | No fixed rule, since only some bytes are escaped | Decode each `%XX` back to its byte | A literal `%` must be `%25`. Decoding twice by habit corrupts data. |
| Base64 (standard) | `A–Z a–z 0–9 + /`, `=` only at the end | $4\lceil n/3\rceil$, never length mod 4 = 1 | Base64 decode, then re-inspect | Stripped `=` makes strict decoders reject it. Length mod 4 = 1 means truncation or another encoding. |
| Base64 (URL-safe) | Same, but `- _` replace `+ /` | Same as standard, padding often stripped | Restore `=`, translate `- _` to `+ /`, then decode | A bare `base64 -d` can truncate silently if you ignore the exit status. |
| Base32 | `A–Z 2–7`, padded with `=` to a multiple of 8 | $8\lceil n/5\rceil$, with 0, 1, 3, 4 or 6 `=` | Base32 decode | `MZXW6YTB` also parses as base64, so tool success proves nothing. |
| ROT13 | Readable-looking letters, with spaces and punctuation intact | Same length as input | Apply ROT13 again (self-inverse) | Applying it to digits or symbols does nothing, so don't expect them to change. |
| Single-byte XOR | Arbitrary bytes, often shown as hex | Same length as input | XOR with the key, found by a crib or a score | Entropy cannot reveal the key. Keys one bit apart give near-miss outputs. |

**Table 2: Which one to try, and what goes wrong if you pick the other**

| Pair | Choose A when… | Choose B when… | Mistake if swapped |
| --- | --- | --- | --- |
| Hex vs base64 | Even length, only `[0-9a-fA-F]` (hex first) | Other letters, `+ /`, `- _` or `=` appear | Base64-decoding hex "works" but returns garbage. |
| Base64 vs base32 | Has lowercase, `+ /` or `- _`, or has 1–2 `=` | Uppercase only with digits 2–7, or has 3, 4 or 6 `=` | Both can parse the same string. Stop and log when two fit. |
| Encoding vs keyed transform | The decoder needs no secret (hex, base64, ROT13) | A fixed key is involved (XOR) | Hunting for a "decoder" when the data needs a key or crib. |
| Hand decode vs tool decode | The string is short, or the tool failed and you need to know why | The string is long and the format is confirmed | A tool alone can't explain a failure. A hand pass alone is slow on long data. |
| Crib vs scoring | You can guess the file type (known header at offset 0) | The plaintext is likely English text | Letters-plus-space scoring on a binary header separates nothing. |

**Triage order:** hex check, then length and padding rules, then alphabet check, then log every fit. Decode once, re-inspect, and verify by meaning. If nothing fits and you have no crib, re-triage before reaching for a tool.

### Interleaved Practice Set

> [!question] **Problem 1: A hex string that decodes to something odd**  
> You find `55727979622c20504753`.  
> (a) What is your first move, and why?  
> (b) After one decode you see `Uryyb, PGS`. Is this finished? What do you try next, and what tells you it worked?

> [!check]- Answer & Why  
> **(a)** It is 20 characters, even length, and every character is in `[0-9a-fA-F]`, so decode it as hex first. A base64 decoder would also accept it (20 is divisible by 4 and hex digits are a subset of the base64 alphabet) but would return garbage.
>
> **(b)** Hex decoding gives `Uryyb, PGS` (10 bytes, `55 72 79 79 62 2c 20 50 47 53`). That is printable but not readable, so it is not finished. "Printable" is not the same as "meaningful". The comma and space are intact while the letters look scrambled, which is the ROT13 pattern. Apply ROT13 once to get `Hello, CTF`. Verify by meaning (readable words). Decode once per layer, re-inspect after each, and don't loop the decoder.

> [!question] **Problem 2: A URL parameter with two layers**  
> A request contains `q=SGVsbG8%3D`.  
> (a) Which layer do you remove first, and what do you get?  
> (b) What is the final plaintext?  
> (c) Another parameter is `rate=100%25`. What does it decode to, and why is it written that way?

> [!check]- Answer & Why  
> **(a)** Remove the percent-encoding first, because it is the outer transport layer. `%3D` is byte `0x3D`, which is `=`, so you get `SGVsbG8=`. If you fed `SGVsbG8%3D` straight to a base64 decoder, the `%` would be rejected.
>
> **(b)** `SGVsbG8=` is 8 symbols with one `=`, which means the input had $n \bmod 3 = 2$ leftover bytes, consistent with $n = 5$ bytes. `SGVs` gives `Hel` and `bG8=` gives `lo`, so the plaintext is `Hello`.
>
> **(c)** It decodes to `100%`. Because `%` is the escape marker, a literal percent sign has to be escaped itself, as `%25` (`0x25` is `%`). Decode once only: decoding `100%` again would try to read `%` as the start of a new escape.

> [!question] **Problem 3: Two fingerprints fit**  
> A challenge gives you `NBSWY3DP`.  
> (a) Which encodings fit the fingerprint, and why can't you stop at the first tool that succeeds?  
> (b) What is the correct decode, and how do you choose?

> [!check]- Answer & Why  
> **(a)** It is not hex (it contains `N`, `S` and others outside `0-9a-f`). It fits base64: 8 characters, a valid alphabet, no padding needed. It also fits base32: 8 characters, only `A–Z` and `2–7`, uppercase, and an input of 5 bytes needs no padding ($n \bmod 5 = 0$). Both decoders will run without error, so "no error" proves nothing. With two fingerprints fitting, stop and log both candidates.
>
> **(b)** Decode each candidate once and verify by meaning. Base32 regroups into 5-bit values (`N`=13=`01101`, `B`=1=`00001`, …), and the 40 bits split into 5 bytes `68 65 6c 6c 6f`, which is `hello`. Base64 gives 6 bytes starting `34 14 96`, which are not readable text. The base32 reading has meaning, so it is the answer.

> [!question] **Problem 4: Hex that looks like noise**  
> You have the hex string `d30a141d57504050`. A hint says it is the start of an image file that was XORed with a single byte.  
> (a) How do you recover the key quickly?  
> (b) Show that the key is right.  
> (c) Would an entropy measurement or a letters-plus-space score help here?

> [!check]- Answer & Why  
> **(a)** Use a crib. The string is 16 hex characters, even length and hex-only, so it decodes to 8 bytes. If the file is a PNG, its first byte is `0x89`, so $k = c \oplus p = \texttt{d3} \oplus \texttt{89} = \texttt{5a}$.
>
> **(b)** XOR the remaining bytes with `5a` and check them against the PNG signature `89 50 4e 47 0d 0a 1a 0a`: `0a⊕5a=50`, `14⊕5a=4e`, `1d⊕5a=47`, `57⊕5a=0d`, `50⊕5a=0a`, `40⊕5a=1a`, `50⊕5a=0a`. Every byte matches, so the output is a known header, which is verification by meaning.
>
> **(c)** No. Fixed-key XOR only relabels byte values, so entropy is unchanged, and on 8 bytes it is capped at $\log_2 8 = 3$ bits anyway. A letters-plus-space score fails too, because the plaintext is a binary header, not English text. A crib is the right tool when you can guess the file type.

### Novel Transfer Challenge

> [!question] **Challenge: The "corrupted" token**  
> A support ticket says: "The token `SGk_IQ` in our logs is corrupted. `base64 -d` complains or prints a truncated result, and the exit status is non-zero."  
> Without running a tool on it first, work out:
>
> 1. Which encodings the fingerprint allows and rules out.
> 2. Why the tool fails, and what the string actually is.
> 3. The repaired string and the decoded plaintext, by hand.
> 4. How you would verify the result, and what you would do if it came out as unreadable bytes.

> [!check]- Answer & Why  
> **1. Fingerprint.** It has lowercase letters, so not an uppercase-only base32 reading, and `_` is not in the base32 alphabet at all. It is not hex (`S`, `G`, `k`, `_`). The `_` points to the URL-safe base64 alphabet, where `- _` replace `+ /` at indices 62 and 63. Length 6 means length mod 4 = 2, which is valid for base64 once padding is restored (it can never be 1).
>
> **2. Why the tool fails.** The string is not corrupted. It has two differences from standard base64: the symbol `_` (URL-safe alphabet) and the missing `=` (padding stripped, as specs like JWS do). A strict standard decoder rejects both. Ignoring the non-zero exit status is how silent truncation happens.
>
> **3. Repair and decode.**
>
> - Translate `_` to `/` and restore padding. With length mod 4 = 2, two `=` are needed, giving `SGk/IQ==`.
> - First group `SGk/`: S=18, G=6, k=36, `/`=63, so the bits are `010010 000110 100100 111111`, which regroup as bytes `48 69 3f`, or `Hi?`.
> - Second group `IQ==`: I=8, Q=16, so the bits are `001000 010000`. The first 8 bits are `00100001` = `0x21`, which is `!`, and the leftover 4 bits are zero.
> - Plaintext: `Hi?!` (4 bytes, consistent with $4\lceil 4/3\rceil = 8$ symbols and $(3 - 4 \bmod 3) \bmod 3 = 2$ pad characters).
>
> **4. Verification and fallback.** `Hi?!` is short readable text, which is verification by meaning. Stop there, because decoding once is enough. Had the result been unreadable bytes, you would re-triage before decoding again: check whether a second encoding fits (base32 was ruled out by `_`), look for a known header, and consider that a keyed transform such as XOR might be layered on top. If zero fingerprints fit and no crib applies, escalate to a labelled free tool.
