## Chapter 2 Synthesis: Representation and Encoding in Practice

The chapter reduces to one loop: **observe, form hypotheses, run the cheapest test that splits them, then observe the new artifact.** What changes between units is what you recognize (a wrapper, a program, a record layout, or a missing parameter) and which test splits the hypotheses.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Unknown artifact"] --> B["Triage: file, first bytes, distinct characters, length, layout"]
    B --> C{"What does the evidence suggest?"}

    C -->|"Wrapper alphabet, repeated tokens, signature"| D["Encoding or container layer"]
    C -->|"Program-like symbols and layout"| E["Language or esolang"]
    C -->|"Structured binary with no known signature"| F["Custom format"]
    C -->|"Random-looking or unreadable"| G["Check signatures and visible parameters"]

    D --> D1["Apply the inverse transform"]

    E --> E1["Identify the language"]
    E1 --> E2["Run it, or write a minimal interpreter, in an isolated container"]

    F --> F1["Build a baseline pair: change one property"]
    F1 --> F2["Compare and record field evidence and status"]
    F2 -->|"Fields still open"| F1
    F2 -->|"Parser built"| F3["Parse the real file and consume it exactly"]

    G -->|"All parameters visible or recoverable"| D1
    G -->|"A required parameter is missing"| H["Treat as crypto: look for the parameter"]

    D1 --> V{"Does the output show new structure?"}
    E2 --> V
    F3 --> V

    V -->|"Yes, and not the goal yet"| A
    V -->|"Yes, goal reached"| Z["Done"]
    V -->|"No"| R["Reject the hypothesis and re-triage within the dead-end budget"]
    R --> B
```

### Side-by-Side Discrimination Table

| Confusable pair | Choose A when | Choose B when | Splitting test | Failure mode |
| --- | --- | --- | --- | --- |
| **A:** Encoding / **B:** Encryption | The inverse needs no unknown value | A required parameter, such as a key, is missing | Try to write the inverse and list every number it needs | Calling data "encrypted" because it looks random |
| **A:** Data wrapper / **B:** Esolang program | Alphabet and grouping match a representation | Symbols and layout match a language's syntax | Count distinct characters, check line structure, test the matching decoder or interpreter | Reading letters and digits as automatic Base64 |
| **A:** Esolang / **B:** Obfuscated mainstream code | The language's own spec explains the symbols | A mainstream parser accepts the file | Syntax-check with the candidate parser without executing | Treating one parser's failure as ruling out every mainstream language |
| **A:** Known format / **B:** Custom format | A signature and structure agree with a documented type | `file` says `data` and signature checks find nothing useful | Check the first bytes and later offsets before reverse engineering | Rebuilding a known format by hand, or trusting a signature alone |
| **A:** Differential analysis / **B:** Static guessing from one dump | You can feed the producer controlled inputs | You have only the sample, so claims stay inferred or open | Name the input change that would disprove the proposed layout | Promoting a tidy pattern to a confirmed field |
| **A:** Identify and run / **B:** Hand tracing | An interpreter exists or the spec is small enough to implement | You need to inspect a specific step after the spec is known | Look up the whole instruction set first | Guessing opcodes with no way to check each guess |
| **A:** Decoder ran / **B:** Layer solved | Only shows the input was accepted | Output has new, checkable structure | Inspect the output as a fresh artifact | "Exit status 0" or "some printable text" counted as success |

### Interleaved Practice Set

Decide what kind of problem each one is before choosing a tool.

> [!question] Practice 1: The decoder that did not complain  
> You receive this string:
>
> `MzkuM3gfo29eK2SaLJyhsD==`
>
> Its length is 24 and it ends in `==`. A Base64 decoder accepts it without error, but the output begins `39.3x` and continues with unreadable bytes. A teammate says, "It is valid Base64, so the result must be encrypted." What do you do?

> [!check]- Answer & Why  
> Do not accept either conclusion yet. The decoder accepting the input shows only that the syntax is legal. The output has not shown convincing new structure.
>
> A cheap competing hypothesis is a letter substitution applied **after** Base64 encoding. ROT13 leaves digits and `=` unchanged and keeps letters as letters, so the Base64 shape survives.
>
> 1. ROT13 gives `ZmxhZ3tsb29rX2FnYWlufQ==`
> 2. Base64 decoding gives `flag{look_again}`
>
> ROT13 is a fixed, keyless inverse, so no secret parameter is involved. The lesson is that a matching charset does not prove your layer order is complete.

> [!question] Practice 2: Seven symbols, then something else  
> A line-structured ASCII file uses only `+ - < > [ ] .`. Running it with a suitable interpreter in a disposable no-network container prints:
>
> `5a6d78685a3374775a575673583246755a4639736232397266513d3d`
>
> Which clues identify the first layer, and what comes next?

> [!check]- Answer & Why  
> The seven-symbol alphabet and program layout point to **Brainfuck** (this program never uses the input instruction `,`). Running it tests that hypothesis.
>
> The output is a **new artifact**, so triage again:
>
> 1. It has 56 characters, an even number, all in `0-9a-f`. Hex-decode it to get `ZmxhZ3twZWVsX2FuZF9sb29rfQ==`.
> 2. That has a Base64 alphabet, a length divisible by 4, and padding. Decode it to get `flag{peel_and_look}`.
>
> Hex characters also belong to the Base64 alphabet. The narrower alphabet and pairwise grouping make hex the better first test.

> [!question] Practice 3: One byte moved  
> A converter turns images into an unknown format. You make two one-row, solid-red inputs that differ only in width: 4 pixels and 8 pixels. The outputs have equal length, and `cmp -l four.bin eight.bin` prints:
>
> `4 4 10`
>
> Where is the change in `od -A d` terms, what are the values, and what can you claim?

> [!check]- Answer & Why
>
> - `cmp -l` counts positions from 1, so position 4 is **offset 3** in `od -A d`.
> - It prints byte values in octal, so `4` and `10` are decimal **4 and 8**.
> - The byte follows the width. It could be a **run length** or a **width field**, and this pair cannot separate the two.
>
> Split them with an 8-pixel row made of 4 red pixels followed by 4 blue pixels. Run-length records predict two counts of 4. A width field predicts that 8 is still stored in the header.
>
> Then test a long solid run, such as 300 pixels, to see whether a one-byte count splits into several records, widens, or carries a flag. Until then the field's status is **inferred**.

> [!question] Practice 4: Three "unreadable" files  
> Choose the first move for each.
>
> - **A:** A binary file begins `1f 8b 08`.
> - **B:** A short text file uses a large range of symbols, and the mainstream parsers you tried reject it.
> - **C:** A script shows that a blob was XORed with a repeating key read from an environment variable. You do not have the variable's value, and you know nothing about the plaintext.

> [!check]- Answer & Why
>
> - **A: Container layer.** The bytes are a gzip signature with the deflate method. Confirm with `file`, decompress with a size limit, and triage the output. High randomness in compressed data does not indicate encryption.
> - **B: Possible golfing language.** Density plus a large alphabet is a cue, not proof. Research candidate languages and run one in an isolated container. Rejection rules out only the parsers you tried. This cue was not demonstrated on a solved CTF example in this chapter, so treat it with extra caution.
> - **C: A crypto problem as it stands.** The algorithm is visible but a required parameter is missing. Look for where the key comes from or what is known about the plaintext. XOR being invertible does not make this keyless.

### Novel Transfer Challenge

> [!question] The chime file  
> A challenge gives you `chime.txt`, containing only the words `tik`, `tok`, `ding` and `dong`, separated by spaces. The total word count is divisible by 4. It begins:
>
> `ding dong tok tok tik ding tik tok ding ding tik ding`
>
> You also receive `packer`, a program that produces the custom file format hidden somewhere inside the challenge. No language called "chime" turns up in your search.
>
> 1. What is your leading hypothesis about the words?
> 2. How would you recover the mapping without blindly trusting it?
> 3. Is an unknown mapping enough to call this encryption?
> 4. After unwrapping, `file` reports only `data`. What next?

> [!check]- Answer & Why  
> **1. Four symbols suggest two bits each.** Four words then make one byte, which agrees with the divisible word count. This is a hypothesis: an unfamiliar word list could also be a small invented language.
>
> **2. Use a signature as a crib.** Test gzip (`1f 8b 08`), taking the most significant bit pair first.
>
| Byte | Bit pairs | Observed words |
| --- | --- | --- |
| `1f` | `00 01 11 11` | ding dong tok tok |
| `8b` | `10 00 10 11` | tik ding tik tok |
>
> This gives `ding=00`, `dong=01`, `tik=10`, `tok=11`. Repeated words agree with their earlier assignments.
>
> The third group is a check you did not use to build the mapping. `08` is `00 00 10 00`, which predicts **ding ding tik ding**, and that matches. Taking the least significant pair first fails immediately, because `ding` and `dong` would both have to mean `11`.
>
> A signature match is still not the finish line. Decode the whole file and require gzip decompression to succeed, including its integrity check, with an output size limit.
>
> **3. No.** There are only 4! = 24 mappings for a chosen bit order, and structural evidence can select one. The missing choice is small and recoverable. If the mapping step were instead combined with an unavailable secret key, the classification would change.
>
> **4. Switch to differential analysis.**
>
> - Check for signatures at later offsets before deciding the whole thing is custom.
> - Run `packer` only in a disposable no-network container, since it is an unknown program.
> - Build the smallest accepted input, then change one property at a time.
> - Record each field with its evidence and status: confirmed, inferred or open.
> - Force edge cases such as long values and set flags, because record lengths may change.
> - Write a parser that consumes the real file exactly, then triage its output again.
>
> **The synthesis:** the odd vocabulary is a representation problem, the signature supplies evidence, the mapping is tested against bytes it was not built from, and the inner `data` calls for a different method. Each layer earns its own hypothesis.

**Next:** ch03.it01 adds **state** as a class of hypothesis.
