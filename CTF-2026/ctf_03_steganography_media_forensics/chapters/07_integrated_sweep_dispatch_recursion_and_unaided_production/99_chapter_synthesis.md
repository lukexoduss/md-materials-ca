## Chapter 7 Synthesis: Integrated Sweep: Dispatch, Recursion, and Unaided Production

This chapter built one habit in four layers. The **sweep table** fixes the order of work. **Dispatch and recursion** handle files that contain other files. **Timed unassisted practice** shows whether the habit holds without help. **Rebuilt extractors** are the instruments you trust to do the reading. Everything below mixes these layers on purpose, because a real file doesn't announce which unit it belongs to.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    RULE["Reason written before each tool runs. Retired material only. Nothing extracted is executed"]
    ROW["Sweep-table row: trigger, reason, rejected alternative, timebox, stop condition"]
    GAIN["g = y/c: next second goes to the highest-gain applicable row"]
    PREFIX["Fixed shape: prefix U0-U4, type-matched block, G1, N1"]
    TYPE["U1 type decides which expensive rows are applicable at all"]
    HASH["Hash the artifact, ledger check, cap check, then dispatch"]
    BLOCK["Type block: declared end vs real size, bounded LSB grid on lossless, skip pixel grid on lossy JPEG"]
    HIT["Signature hit or trailing remainder"]
    REPARSE["Full re-parse before counting a layer"]
    EXT["Rebuilt extractors: PNG big-endian, RIFF little-endian, chunk arithmetic"]
    KAT["Known-answer test passes on a fixture before touching evidence"]
    ACCOUNT["Parse ends at N of N, or the remainder is evidence"]
    NEST["Payload is itself a carrier: back to HASH, max depth 3"]
    LOOP["Cap reached or hash repeated: stop and re-triage"]
    TEXT["Payload is text: plausibility check, then submit"]
    NULL["N1: bounded null statement listing probes actually run"]

    RULE --> ROW
    ROW --> GAIN
    GAIN --> PREFIX
    PREFIX --> TYPE
    TYPE --> BLOCK
    HASH --> TYPE
    KAT --> EXT
    EXT --> BLOCK
    EXT --> ACCOUNT
    BLOCK --> HIT
    ACCOUNT --> HIT
    HIT --> REPARSE
    REPARSE -->|"validated"| NEST
    REPARSE -->|"fails"| NULL
    NEST -->|"new hash"| HASH
    NEST -->|"repeat or cap"| LOOP
    NEST -->|"final file is text"| TEXT
    LOOP --> NULL
    BLOCK -->|"all bounded rows exhausted"| NULL
    TEXT -->|"fails plausibility"| NULL
```

**Reading the map.** The top row is the discipline: every tool run needs a stated reason, and every row has its own stop condition. The middle is the flow: hash first, then type, then the matching block. The bottom is what keeps the flow honest: validation by re-parse, a depth and hash cap, and tested extractors. A sweep that finds nothing still ends with a bounded null statement (N1) rather than "clean."

### Side-by-Side Discrimination Table

| Confusable pair | Use A when… | Use B when… | Failure mode if you swap them |
| --- | --- | --- | --- |
| **Signature hit** vs **validated layer** | A scanner such as `binwalk` reports a magic-byte match at an offset. This is a *lead*. | A full re-parse of the carved bytes succeeds. Only now does it count as a layer. | Counting coincidental magic bytes as layers, or treating a successful `unzip` as proof of progress. |
| **`binwalk` finds nothing** vs **file is clean** | You can say "no known signature found." | You can list the probes you ran (declared-end vs real-size, parse accounting, the LSB grid, and so on). That is a bounded null (N1). | Writing "clean" when you only know the file contains no *known signatures*. |
| **Ledger check** vs **cap** | You need loop proof: this exact hash has been seen, so you are going in circles. | You need a budget: depth 3 reached, so stop and re-triage. | Comparing only to the parent hash misses A→B→A loops. Raising the cap with no stated reason turns a budget into a wish. |
| **`file`** vs **file extension** | They disagree. Trust `file`. | They agree. Proceed, and the reason is still written. | Dispatching a "`.jpg`" that is really a PNG to the wrong block. |
| **Lossless pixels with a covered parse** vs **lossy JPEG** | Run the bounded LSB grid with a magic-byte oracle. | Skip the pixel grid and spend the time on rows that *are* applicable. | Running a spectrogram-style or pixel row on a type where it has no input. This is "one universal order" in action. |
| **Stop condition met** vs **plausibility check** | A row's stop condition tells the *row* to end. | The plausibility check tells you the *payload* is real before you submit. | Stopping on a false positive, or continuing past a real payload. |
| **PNG fields** vs **WAV (RIFF) fields** | Big-endian (`>`). A chunk is `4 + 4 + length + 4` bytes, and the CRC covers type plus data. | Little-endian (`<`). A chunk is `8 + length` bytes, plus one pad byte if length is odd. | Cursor drifts, so every later chunk looks like garbage. |
| **Known-answer test passes** vs **extractor is right about the real carrier** | The test shows your code does what you *meant*. | Only a clean accounting of the real file (N of N, or an evidenced remainder) speaks to the carrier itself. | Believing that a passing test proves your assumptions about the evidence. |
| **`crc_ok=False`** vs **payload found** | It is *tamper evidence*: something differs from what the CRC expects. | A payload is something you carved, re-parsed, and plausibility-checked. | Declaring a find from a bad CRC alone. |
| **Recognition** vs **production** | Re-reading a unit is fine when you are *learning* a new idea. | Only a passing blank-file run, from a hexdump you read yourself, counts as being able to write it. | "I recognise this code" feels like skill but fails the first time a field needs a format string from memory. |
| **Mismatch "looks close"** vs **exact match** | Never acceptable for a known-answer test. | The only acceptable result. | Reading `\x12\x96` as a new finding when it is a bit-order bug. |

### Interleaved Practice Set

These four problems deliberately jump between units. Try each one before opening the answer.

> [!question] Problem 1: The mislabeled image  
> A retired practice file is named `holiday.jpg`. `file` reports it as PNG image data. You haven't yet run anything else. A teammate says, "Just run the LSB grid first, it's quick." Your next row should be which, what must you do before any dispatch, and why not the grid first?

> [!check]- Answer & Why
>
> - **Trust `file`, not the extension.** The file is a PNG, so it goes to the PNG-matched block.
> - **Hash it and do the ledger check *before* dispatch.** Every artifact is hashed before a tool touches it, and the ledger and cap sit in front of dispatch.
> - **Next cheap row: compare the declared end with the real size.** A PNG's declared end (the end of its final chunk) can be compared with the file's byte size before any scanner or pixel work.
> - **The grid comes later, not never.** PNG is lossless, so the bounded LSB grid with a magic-byte oracle is applicable. But cheap rows go first, and the declared-end comparison costs a moment and can settle a lot. The grid is the expensive row and belongs after the cheap ones.
> - **State the reason before each run**, for example: "`file` and extension disagree, so I'm trusting `file` and dispatching as PNG."

> [!question] Problem 2: The tidy loop  
> You carve a signature hit out of a carrier and `unzip` succeeds. Inside is a file whose hash you record as **B**. Carving *that* yields a file with hash **A**, the same hash as the original carrier. Your cap is depth 3 and you are at depth 2. A teammate says: "We have one level of budget left, so let's go one deeper."
>
> What do you do, and what would be a bad reason to proceed?

> [!check]- Answer & Why
>
> - **Stop and re-triage.** A repeated hash is loop proof, which the ledger exists to catch. It means you are going in circles, not descending.
> - **The leftover budget is irrelevant.** Cap and ledger are separate guards. A repeated hash stops the dive regardless of how much cap remains.
> - **Why "unzip succeeded" is not a reason:** a successful `unzip` is not proof of progress. Validate by re-parse and check whether the result is *new*.
> - **Bad reason to proceed:** raising the cap with no stated reason. A bigger budget cannot fix a loop.
> - **Write it up.** The loop and the dead end go in the write-up, because omitting dead ends is itself an error trap.
> - **Comparing only to the parent hash would have missed this** if the loop had been longer (A→B→C→A). The ledger holds every hash.

> [!question] Problem 3: The drifting cursor  
> You are rebuilding a RIFF (WAV) chunk walker. On your known-answer fixture, the first chunk has length 16 and the second chunk (`data`) has length **5**. After the second chunk your walker's cursor lands one byte too early, and the third chunk's four-character type looks like garbage. A teammate suggests loosening the test so "close" output passes so you can move on to the real evidence file.
>
> (a) What is the bug? (b) How many bytes does the second chunk occupy in the file? (c) What do you do about the teammate's suggestion?

> [!check]- Answer & Why
>
> - **(a)** RIFF chunks are padded: **one pad byte follows when the length is odd**. Length 5 is odd, so the walker forgot the pad byte and ended one byte early.
> - **(b)** `8 + length` bytes plus the pad: 8 + 5 + 1 = **14 bytes**.
> - **(c)** Refuse. A known-answer test needs an **exact match**, and tolerating "looks close" hides precisely this kind of bug. Never touch evidence with an extractor that hasn't passed.
> - **If the fix fails again:** the same test failing a second time means stop and return to the source unit. Don't keep retyping; re-derive the rule from a hexdump of the fixture.
> - **Caveat:** even after it passes, the test shows only that your code does what you meant, not that your assumptions about the real carrier are correct.

> [!question] Problem 4: Choosing the next second  
> You are doing a timed, unassisted sweep on a retired file. `file` says JPEG, and `exiftool` has run. You have two candidate rows:
>
> - **Row X:** bounded LSB grid on the pixels. Cost 2 minutes, estimated yield 0.30.
> - **Row Y:** compare declared end with real size. Cost 1 minute, estimated yield 0.20.
>
> Using $g = y/c$ alone, which would you run? Then say what the *correct* choice is and why, and what you write if both rows come up empty.

> [!check]- Answer & Why
>
> - **Arithmetic alone:** X gives 0.30 / 2 = 0.15 per minute. Y gives 0.20 / 1 = 0.20 per minute. Y wins on gain.
> - **But applicability comes first.** The next second goes to the highest-gain *applicable* row. For a lossy JPEG the pixel grid is skipped, so Row X is not applicable at all. Y is correct for a second, stronger reason.
> - **Lesson:** the type (U1) decides which expensive rows exist; the gain formula only ranks rows that survived that filter.
> - **If Y is empty and no other applicable row yields anything,** you write a **bounded null statement (N1)**: for example, "no trailing bytes past the declared end; the pixel grid was skipped because the file is lossy JPEG." You list the probes *actually run*, not "clean."
> - **Do not write "binwalk found nothing, so it's clean."** It only knows signatures.

### Novel Transfer Challenge

> [!question] The unfamiliar carrier  
> You are practising on retired material only. The file is `party.gif`. You haven't built a GIF extractor before, and the course did not cover GIF. `file` agrees with the extension. The file is **4,096 bytes** on disk.
>
> You make a tiny GIF fixture, hexdump it, and from that hexdump write and test a block walker. The GIF specification places a trailer byte `0x3B` as the final byte of a well-formed GIF. Your walker, tested on the fixture with an exact known-answer match, parses the real file and reports it **ends at offset 3,100 with the trailer**, i.e. it accounts for **3,101 of 4,096** bytes.
>
> The remaining bytes begin with the ZIP signature. You carve them out. The archive contains two files: `inner.png` and `viewer.exe`. `inner.png` re-parses cleanly with your PNG walker as **N of N** bytes.
>
> Write the sweep as an ordered list of rows. For each, give the trigger and reason, and say what the next step is. Make sure your answer covers: (1) where the first-principles knowledge about field layout comes from, (2) the remainder, (3) the validation, (4) the nested carrier, (5) the `.exe`, and (6) what you write if everything past this point comes up empty.

> [!check]- Answer & Why  
> **Ordered rows**
>
> 1. **Prefix: hash, `file`, `exiftool`.** Trigger: unknown file. Reason stated first: "establish identity and start the ledger." Record the hash in the ledger at depth 0.
> 2. **Build the extractor from the fixture, not from memory.** Trigger: a field you can't format-string from memory. Reason: "stop and re-derive from a hexdump of the fixture." Run the **known-answer test** to an exact match *before* touching the evidence. Do not assume the byte order of multi-byte fields from PNG or WAV habits (PNG is big-endian, RIFF little-endian, and GIF may differ from both). Read the order off the hexdump.
> 3. **Compare declared end with real size.** Trigger: container known. Reason: "cheap row, before any scanner." Result: the parse ends at 3,101 of 4,096, so **995 bytes remain**. A remainder is evidence, not noise.
> 4. **Carve the remainder and validate by full re-parse.** Trigger: signature hit (ZIP magic). Reason: "a hit is only a lead." The archive re-parses, so it counts as a layer. Hash it, check the ledger (new hash), record **depth 1**.
> 5. **List the archive's contents and hash each member.** Trigger: new layer. Record `inner.png` and `viewer.exe` hashes in the ledger. Both are new.
> 6. **`viewer.exe`: hash, record, and do not run it.** Invariant: nothing extracted is executed. You may identify it with `file` and list it in the write-up, but it is never executed.
> 7. **`inner.png`: is it a carrier?** Yes, it re-parses N of N and is lossless, so the **bounded LSB grid with a magic-byte oracle** applies. Dispatch happens only after the hash and ledger check, with depth now 2, under the cap of 3. The cap is a budget, and it is not raised without a stated reason.
> 8. **If the grid's oracle hits:** validate by re-parse, then, if the payload is text, run the **plausibility check** before submitting. Use *your own copy's* value and never another writeup's flag.
> 9. **If a result is itself a carrier,** it goes back through hash → ledger → dispatch, but stop at depth 3 or on a repeated hash.
>
> **Why this order**
>
> - Cheap rows (identity, declared-end vs real size) run before the expensive pixel grid, and the type decides which expensive rows are applicable.
> - Each row has a stop condition. A real payload that passes the plausibility check ends the sweep early, because a longer sweep is not a better sweep.
>
> **If everything comes up empty (N1).** Write a bounded null statement listing the probes actually run: file identity and metadata, declared-end vs real size (995-byte remainder found and carved), ZIP re-parse, the PNG parse N of N, and the bounded LSB grid with its stated bit-order and parameters. Say *what was not tried*. Do not write "clean." List the dead ends too, and record your own tool versions, since they may not match another image.
>
> **Why the known-answer test matters here:** it proves your walker does what you meant on the fixture. It does *not* prove your assumptions about `party.gif` itself, which is why the "ends at 3,101 of 4,096" accounting, with the remainder treated as evidence, is the check that speaks to the real file.
