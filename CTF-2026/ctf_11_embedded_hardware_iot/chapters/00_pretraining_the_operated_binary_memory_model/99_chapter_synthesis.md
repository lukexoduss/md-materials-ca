## Chapter 0 Synthesis: Pretraining — The Operated Binary & Memory Model

*Note on sourcing: the causal connections, discrimination framing, and all practice scenarios below are my own instructional synthesis built on top of your four completed unit anchors. The underlying technical facts (x86-64 SysV ABI behavior, ELF magic bytes, GDB command semantics) are established, well-documented conventions I hold with high confidence — consistent with how your own anchors already state them as fact. Anything that goes beyond those anchors (numeric offsets in invented scenarios, "likely" readings of ambiguous signals) is marked [Inference] or [Unverified] inline, and should be confirmed empirically against a real target before being trusted, exactly as the chapter itself teaches.*

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["ABI fact: call is the ONLY implicit stack write for control flow (System V AMD64, le6 int/ptr args)"] --> B["Frame invariant: saved rbp @ [rbp+0x0], return addr @ [rbp+0x8] — fixed BEFORE 'sub rsp,N' runs"]
    B --> C["Overflow threshold = actual compiler-chosen stack offsets, NOT declared buffer size"]
    C --> D["Reading the real offsets means reading disassembly: control-flow ops (call / cmp+jcc / ret) vs data-movement ops (mov / lea)"]
    D --> E["Disassembly is a map of possible paths, not a script — the frame-bounding call usually lives one level up the stack"]
    E --> F["Zoom out: same 'verify, don't assume' discipline, applied leaving one ELF for an unknown blob"]
    F --> G["Magic bytes + endianness: fixed-offset fingerprints; byte order is format-defined, not system-defined"]
    G --> H["A short signature match can be coincidence — corroborate by offset position + sane header parse"]
    H --> I["Corroboration formalizes into a triage pipeline: file -> strings -> signature scan -> entropy"]
    I --> J["'data' = no rule fired, not corrupted. Confident label = header shape, not integrity. Entropy = unpredictability, not identity."]
    J --> K["Unifying meta-skill: never trust one signal — verify independently before acting, from registers to raw bytes"]
    C -.->|same discipline, different layer| H
    B -.->|same discipline, different layer| G
```

### Side-by-Side Discrimination Table

| Concept A | Concept B | Use A when… / Use B when… | Failure mode if confused |
| --- | --- | --- | --- |
| `$rbp+0x8` heuristic for the return address | Empirical verification (`x/2gx $rbp`, `bt`) | Use the heuristic to form a fast hypothesis in a frame-pointer-maintained function; use verification *always* before trusting or acting on the number | The heuristic breaks silently once `$rbp == $rsp` (optimized-out / omitted frame pointer) — you compute a "return address" that's actually a local variable |
| Control-flow instructions (`call`, `cmp`+`jcc`, `ret`) | Data-movement instructions (`mov`, `lea`) | Read control-flow ops to find where execution *can* go; read data-movement ops to find what's written *where* | Narrating disassembly top-to-bottom as if every `mov` executes in sequence ignores that a `jcc` may skip or repeat the block entirely |
| Buffer's declared/source size | Actual compiler-chosen stack offset | Declared size tells you programmer intent; the real offset (`rbp-0x50` vs `rbp-0x4`) tells you the real distance to the next thing in the frame | Assuming the overflow threshold equals `sizeof(buf)` can be off by whatever padding/alignment/local-ordering the compiler actually emitted |
| Magic-byte pattern match | Corroborated format identification | A match is a *candidate*; corroboration (right offset + header fields parse sensibly) is what lets you *act* on the identification | A short (3–4 byte) magic pattern can match by chance inside unrelated data — treating the first hit as confirmed identity causes misreads |
| `file` → `data` | `file` → a confident label (e.g. "ELF 64-bit LSB") | `data` means no rule fired, not "broken"; a confident label means the *header* looks like X, not that the whole file is intact | Either direction wastes effort: giving up on `data` as "corrupted," or trusting a label as proof of integrity |
| High entropy value (~7.8–7.9) | Conclusion "encrypted" or "compressed" | Entropy flags *where* data is unpredictable; it never says *why* on its own — that still needs signature/structural evidence | Reading 7.8 as "exactly encrypted" (or exactly compressed) assumes a conclusion the number alone cannot support |

### Interleaved Practice Set

> [!question]  
> You're at a breakpoint inside a nested call. `bt` shows 3 frames. You compute the return address as `$rbp + 0x8` and get `0x401234`. But disassembling the current function's prologue, you see no `push rbp; mov rbp, rsp` pair — just `sub rsp, 0x18` right after `endbr64`. What does this tell you about the number you just computed, and what should you check instead?

> [!check]- Answer & Why  
> No `push rbp`/`mov rbp, rsp` means this function never pins a frame pointer — `$rbp` still holds whatever the *caller* left there, not a pointer into this frame. The `[rbp+0x0]`/`[rbp+0x8]` invariant only holds "in a frame-pointer-maintained function" — it has silently stopped applying here, and `0x401234` cannot be trusted. Correct move: don't lean on the arithmetic at all in this case. Read the true return location off `$rsp` at function entry (before `sub rsp` runs), and let an actual unwinder (`bt`, which uses CFI/DWARF rather than an rbp assumption) report the chain — then cross-check with `x/2gx` at the derived address to see whether it even looks like a code pointer into the caller.

> [!question]  
> Disassembling a function, you see it ends in `call 0x4011a0` — an address not shown anywhere in your local excerpt. Separately, the file containing this function begins with the bytes `7F 45 4C 46`. What do these two gaps have in common, and what's the concrete next step for each?

> [!check]- Answer & Why  
> Both are cases of "a single local signal is a candidate, not a conclusion." The `call` target being out of view is the same situation as a frame-bounding call usually being invisible locally — the next step is to resolve the address directly (disassemble at `0x4011a0`, check the symbol table) rather than guessing from the mnemonic alone. The `7F 45 4C 46` bytes are the canonical ELF magic at offset 0 — but a magic match is corroborated, not assumed: confirm it sits at true offset 0 (it does, which matters), and that the following header fields (class, data-encoding, machine type) parse into something architecturally sane, before trusting "well-formed ELF" rather than just "four bytes that happen to match."

> [!question]  
> Inside a firmware image you find the ASCII bytes `HDR0` at offset `0x400`. Running `file` on the whole image returns `data`. What can you conclude right now, what can't you conclude, and what are the next three commands you'd run, in order?

> [!check]- Answer & Why  
> You can conclude: there's a recognizable ASCII tag at a specific, non-zero offset — a candidate marker, nothing more. You cannot conclude what `HDR0` *means* (no spec has been referenced for it — this is exactly the kind of claim that stays [Unverified] rather than invented), and `file` returning `data` only means no rule in its database matched the image's header — it does not mean the image is corrupt. Next three commands, in order: `strings -n 8` across the whole image to collect readable leads (version strings, tool names that might explain `HDR0`); a broader signature scan to see if `HDR0` recurs at a predictable stride (suggesting a partition table) or appears elsewhere with different surrounding bytes; then an entropy sweep across the image to see whether the region right after `0x400` is flat (plain metadata) or high (compressed/encrypted payload) — treating all three as partial, corroborating signals, not a final answer.

> [!question]  
> Binary A crashes with `*** stack smashing detected ***` and exit code 134. Binary B — extracted from a firmware region whose entropy came back at 7.9 — crashes with a bare `SIGSEGV` at `0x4242424242424242`. Before concluding "Binary B has no canary," what should you check, and how do the two crash signatures differ in what they actually tell you?

> [!check]- Answer & Why  
> The two signatures are the chapter's detection pairing in action: Binary A's message + exit code is the signature of a contiguous overflow caught *before* `ret` by a present, functioning canary. Binary B's bare SIGSEGV at a recognizable attacker-chosen pattern is the signature of control flow reaching an attacker-controlled address with nothing catching it first — consistent with no canary, but not proof of it by itself. Before concluding "no canary," check the disassembled prologue/epilogue directly for the presence (or absence) of canary load/check instructions — that's the actual evidence, not the crash message alone. Separately, keep the 7.9 entropy reading in its proper lane: it says the *region* is unpredictable (consistent with a stripped or packed binary), and says nothing about whether stack protection was compiled in. Conflating "high-entropy region" with "protections stripped" is exactly the single-signal leap this chapter warns against.

### Novel Transfer Challenge

> [!question]  
> You pull a raw flash dump from an IoT router — no filesystem, just bytes. `file` on the whole dump returns `data`. `strings -n 8` turns up a few URL-looking strings and the literal substring `U-Boot`. Entropy across the dump isn't uniform: roughly the first 20% sits around ~1.2, and a stretch starting near the 35% mark sits around ~7.9. A signature scan inside that high-entropy stretch finds `7F 45 4C 46` at a *sub-offset*, not at the very start of the stretch. Disassembling a function near a `recv`-like call inside that embedded binary, you see `sub rsp, 0x38` in the prologue, followed by a loop doing `mov byte ptr [rbp-0x30+rcx], al` with `rcx` incrementing, no `cmp`/`jcc` bounding it, feeding into `call strcpy@plt`.
>
> (a) What can/can't you conclude about the two entropy regions? (b) Why is the ELF magic landing *mid-stretch* itself informative, and how would you confirm it's genuine rather than coincidental? (c) Using only the frame invariant and the instructions shown, how many bytes can the loop write before reaching the saved return address — and which parts of that answer are givens vs. things you'd still need to verify? (d) Which of your own conclusions above are [Inference] vs. directly supported?

> [!check]- Answer & Why  
> **(a)** Entropy only flags unpredictability, never identity. The ~1.2 region is consistent with structured/repetitive data (a header, padding, plain text/config); the ~7.9 region is consistent with compressed, encrypted, or dense machine code — which of those it is cannot be read off the number alone. [Inference] Given the `U-Boot` string and typical router layout, a plausible read is "low-entropy region = bootloader/header area, high-entropy region = a compressed kernel or filesystem image" — but this is a context-clue inference, not something the entropy numbers themselves prove, and should be held as inference until corroborated by structure.
>
> **(b)** A format's magic bytes sit at *that format's own* offset 0, not necessarily at the start of whatever larger stretch it's embedded in — so the magic landing mid-stretch is exactly what you'd expect for a genuine embedded file sitting inside a larger blob (a container, a compressed archive, or simply unrelated dense data preceding it). It isn't suspicious by itself. To confirm it's genuine rather than a 4-byte coincidence: check that the bytes immediately following parse as a sane ELF header — a plausible `e_machine`, a non-nonsensical class/data-encoding pair, and section/program header offsets that point back inside the blob rather than out of bounds. Only then does "embedded ELF" move from candidate to corroborated.
>
> **(c)** Direct arithmetic from the frame invariant: saved `rbp` sits at `rbp+0x0`, return address at `rbp+0x8`, fixed because `sub rsp, 0x38` runs *after* `rbp` is pinned. The write starts at `rbp-0x30`, so the distance to saved `rbp` is `0x30` bytes, and to the return address is `0x30 + 0x8 = 0x38` bytes. With no visible `cmp`/`jcc` bounding the loop, and an unbounded `strcpy` downstream, the write isn't self-limiting — it can reach and overwrite the return address and beyond. **Givens from the scenario:** the `-0x30`/`0x38` offsets and the absence of a bounding jump *in the shown excerpt*. **Still needs verification before trusting this against a real target:** that the function genuinely maintains a frame pointer throughout (the excerpt only shows `sub rsp`, not a confirmed `push rbp`/`mov rbp,rsp` — if that's missing, this whole arithmetic is invalid, per the first practice problem above); that the loop bound is truly absent and not just outside the excerpt (a local disassembly is a map, not the whole script); and that no canary check sits between the buffer and the saved `rbp` — if one does, a real overflow should produce the stack-smashing message and exit 134, not a clean return-address hijack.
>
> **(d)** The "likely bootloader + likely compressed kernel" reading in (a) is [Inference] — plausible from context, not proven by the entropy numbers. The corroboration steps in (b) are the chapter's established verification procedure, not new inference. The arithmetic in (c) (`0x30`, `0x38`) is a direct, confirmed computation from the given offsets, but the conclusion "it can reach the return address" rests on the unverified assumptions flagged above, and should be confirmed with `x/i` around the real prologue, `x/2gx $rbp`, and a check for canary instructions before being trusted on an actual device.
