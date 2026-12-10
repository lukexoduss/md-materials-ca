## Bit Masks, Shifts, and Bit Planes (Produced, Not Read)

### Advance Organizer

**Goal.** Take one byte, say which bit sits at position $k$, and write Python that packs a list of bits back into bytes in either direction. These are the two moves behind every "hidden in the low bits" technique. Later units ask where to look. This one is only about the arithmetic you will use once you get there.

**Refresher.** An image is a grid of pixels (Images are pixel grids). In an 8-bit grayscale image each pixel is one byte, a whole number from 0 to 255. You also need to follow Python at audit level, meaning you can read a short loop and say what it does. This unit asks you to write one.

**New words, defined now:**

- **Bit:** one binary digit, 0 or 1. A byte is 8 of them.
- **Bit position $k$:** counted from the right, starting at 0. The rightmost bit is position 0 and the leftmost is position 7.
- **Weight:** the value a bit adds to the byte when it is 1. Position $k$ has weight $2^k$.
- **LSB / MSB:** least and most significant bit, the rightmost (weight 1) and leftmost (weight 128).
- **Mask:** a number with 1s only at the positions you care about. Combining it with a byte using AND (`&`) zeroes everything else.
- **Shift (`>>`):** slide all bits right, dropping the ones that fall off the end.
- **Bit plane:** bit $k$ of every pixel, collected into one grid. "Plane 0" is the LSB of every pixel.

**Where this applies.** You have a pixel grid or a run of sample bytes, and you need to read one bit from each value. You also need it when a tool's output is a stream of bits that must become bytes.

**Timebox: 30 minutes for a novice.** Stop and re-triage if your packing function still fails the known-answer test after 3 attempts. Do not keep editing code. Re-derive a 2-byte case on paper first (see Boundary Conditions).

**Working rule for the whole unit.** Before every command, write one sentence saying what you expect and why you are running it. A line you cannot justify is a line you do not run.

**Artifacts used.** Every artifact here is a real, public format artifact, not a made-up one. The PNG signature bytes come from the PNG specification (W3C / ISO 15948). The `%PDF-1.7` header comes from the PDF specification (ISO 32000). The characters come from ASCII. There is no retired challenge file in this unit, because locating the pixel data inside a real challenge image needs header reading. That is the next unit, and it would break the depth-over-coverage rule here.

---

> [!question] Entry Prediction  
> The byte `0b10110101` is 181 in decimal. Count positions from the right, starting at 0. Without running anything, what is bit 4? Then say what you expect `181 & 16` to print. Why might a naive approach fail?

> [!check]- Answer & Why  
> Written with positions labeled, the byte is `1 0 1 1 0 1 0 1` for positions 7 down to 0. Bit 4 is **1**.
>
> `181 & 16` prints **16**, not 1. The mask for position 4 is $2^4 = 16$, so a 1 at that position survives as the value 16. A naive reader who expects 0 or 1 will mistake 16 for "true, but weird". The fix is to shift the bit down to position 0 before masking, or to compare the result with 0. Both appear in the worked example.

---

### Conceptual Why + Worked Example

**Why masks work.** AND (`&`) keeps a bit only where both inputs have a 1. A mask with a single 1 at position $k$ throws away all other positions. Shifting right by $k$ then slides the survivor down to position 0, so the answer is exactly 0 or 1.

$$
\text{bit}_k(x) = (x \gg k)\ \&\ 1
$$

**Weights explain why the LSB is quiet.** Position $k$ adds $2^k$ when set. The LSB contributes 1 and the MSB contributes 128. Changing the LSB moves a value by 1 and changing the MSB moves it by 128.

```
(svg_diagram)
```

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 640 200" role="img" aria-label="(svg_diagram) Byte 0b10110101 with bit positions, values, weights, and the mask for bit 4" font-family="monospace" font-size="14" fill="currentColor" stroke="currentColor">  
<title>(svg_diagram) Byte 0b10110101: bit positions, values, weights, and the mask for bit 4</title>  
<text x="40" y="18" stroke="none">MSB (most significant)</text>  
<text x="600" y="18" text-anchor="end" stroke="none">LSB (least significant)</text>  
<g fill="none" stroke-width="1.5">  
<rect x="40" y="60" width="60" height="40" /><rect x="110" y="60" width="60" height="40" />  
<rect x="180" y="60" width="60" height="40" /><rect x="250" y="60" width="60" height="40" />  
<rect x="320" y="60" width="60" height="40" /><rect x="390" y="60" width="60" height="40" />  
<rect x="460" y="60" width="60" height="40" /><rect x="530" y="60" width="60" height="40" />  
</g>  
<g text-anchor="middle" stroke="none">  
<text x="70" y="52">pos 7</text><text x="140" y="52">pos 6</text><text x="210" y="52">pos 5</text><text x="280" y="52">pos 4</text>  
<text x="350" y="52">pos 3</text><text x="420" y="52">pos 2</text><text x="490" y="52">pos 1</text><text x="560" y="52">pos 0</text>  
<text x="70" y="87" font-size="20">1</text><text x="140" y="87" font-size="20">0</text><text x="210" y="87" font-size="20">1</text><text x="280" y="87" font-size="20">1</text>  
<text x="350" y="87" font-size="20">0</text><text x="420" y="87" font-size="20">1</text><text x="490" y="87" font-size="20">0</text><text x="560" y="87" font-size="20">1</text>  
<text x="70" y="124">128</text><text x="140" y="124">64</text><text x="210" y="124">32</text><text x="280" y="124">16</text>  
<text x="350" y="124">8</text><text x="420" y="124">4</text><text x="490" y="124">2</text><text x="560" y="124">1</text>  
<text x="70" y="160">0</text><text x="140" y="160">0</text><text x="210" y="160">0</text><text x="280" y="160" font-weight="bold">1</text>  
<text x="350" y="160">0</text><text x="420" y="160">0</text><text x="490" y="160">0</text><text x="560" y="160">0</text>  
</g>  
<text x="40" y="190" stroke="none" font-size="12">row 1: bit value · row 2: weight (2^pos) · row 3: mask 1&lt;&lt;4 = 0b00010000</text>  
</svg>

The diagram encodes three things: position (right to left), weight (doubling leftward), and a mask (a single 1 selecting one column). 181 is $128 + 32 + 16 + 4 + 1$, which matches the 1s in row 1.

---

**Worked example 1: reading one bit of a real byte.**

*Reason before running:* the first byte of every PNG is `0x89`. I want to see how I isolate bit 3 of it, one step at a time, so I can trust the one-line formula later.

```python
# Base image: debian:bookworm-slim   Package: python3 (apt-get install -y python3)
# Authoring capture: Ubuntu 24.04.5, Python 3.12.3. This code uses only integer
# operations, so your pinned Debian python3 should print identical output [Inference].
# Record your own `python3 --version` in your transcript.
b = 0b10110101
print("value", b, hex(b))
for k in range(7, -1, -1):
    print("bit", k, "=", (b >> k) & 1)

p = bytes.fromhex("89504e470d0a1a0a")   # PNG signature, public spec
x = p[0]                                  # 0x89 = 0b10001001
mask = 1 << 3
print("mask", f"{mask:08b}", "x&mask", f"{x & mask:08b}", "shifted", (x & mask) >> 3)
```

Observed output:

```
value 181 0xb5
bit 7 = 1
bit 6 = 0
bit 5 = 1
bit 4 = 1
bit 3 = 0
bit 2 = 1
bit 1 = 0
bit 0 = 1
mask 00001000 x&mask 00001000 shifted 1
```

**Why each step.**

- `1 << 3` builds the mask `00001000`, a single 1 at position 3.
- `x & mask` zeroes every other position and leaves `00001000` because `0x89` has a 1 there.
- `>> 3` slides that survivor to position 0, so the result is 1.
- The loop confirms the diagram: bit 4 of 181 is 1, as predicted in the Entry Prediction.

**Alternative rejected.** `format(b, '08b')[k]` also works, but string index 0 is the *leftmost* bit, which is position 7. It reverses the numbering and invites off-by-one errors. Arithmetic keeps position 0 on the right, consistent with the weights.

---

**Worked example 2: packing bits into bytes, in two orders.**

A hidden message arrives as a long stream of bits, one from each pixel. To read it you must group 8 bits into a byte. **Which of the 8 bits is the most significant?** That choice is a parameter of whoever wrote the embedding tool. It is not a law of nature.

- **MSB-first:** the first bit you read becomes position 7. Each new bit shifts the running value left.
- **LSB-first:** the first bit you read becomes position 0. Each new bit goes one position further left.

*Reason before running:* the ASCII letter `H` is `0x48 = 0b01001000`. If I feed those exact 8 bits through both packers, the one that returns `0x48` shows me what each order does, and the known-answer test tells me my code is right.

```python
# Same base image and package as above.
def pack_msb_first(bits):
    out = bytearray()
    for i in range(0, len(bits) - len(bits) % 8, 8):
        v = 0
        for bit in bits[i:i+8]:
            v = (v << 1) | bit        # make room on the right, drop bit in
        out.append(v)
    return bytes(out)

def pack_lsb_first(bits):
    out = bytearray()
    for i in range(0, len(bits) - len(bits) % 8, 8):
        v = 0
        for j, bit in enumerate(bits[i:i+8]):
            v |= bit << j             # j-th bit read lands at position j
        out.append(v)
    return bytes(out)

H  = [0,1,0,0,1,0,0,0]
hi = [0,1,0,0,1,0,0,0, 0,1,1,0,1,0,0,1]      # 'H' then 'i' (0x69), written MSB-first
print("H msb", pack_msb_first(H).hex(), "H lsb", pack_lsb_first(H).hex())
print("Hi msb", pack_msb_first(hi), "lsb", pack_lsb_first(hi).hex())
assert pack_msb_first(hi) == b"Hi"           # known-answer test
```

Observed output:

```
H msb 48 H lsb 12
Hi msb b'Hi' lsb 1296
```

**Reading the result.** The same 16 bits give `Hi` under one order and `0x12 0x96` under the other. `0x12` is 18, which is not a letter you would read as text. `0x96` is also outside ASCII's 0–127 range. The two functions agree on nothing, so a wrong order does not give *slightly* wrong text. It gives garbage.

**Decision rule you can state:** if you do not know the embedder's order, pack both and compare against a known answer. Do not pick one and hope.

---

### Faded Example

*Reason before running:* the second byte of `Hi` is `i = 0x69 = 0b01101001`. Fill the three blanks, then predict the byte from each packer before you check.

```python
bits = [0,1,1,0,1,0,0,1]

# Step 1: read position 5 of the byte 0x69 (use arithmetic, not string slicing)
pos5 = (0x69 >> ____) & ____

# Step 2: MSB-first packing, loop body
v = 0
for bit in bits:
    v = (v << 1) | ____

# Step 3: LSB-first packing, loop body
v = 0
for j, bit in enumerate(bits):
    v |= bit << ____
```

> [!question] Fill in the blanks, then predict  
> (a) What are the blanks in Steps 1–3? (b) What does Step 2 produce? (c) What does Step 3 produce?

> [!check]- Answer & Why  
> (a) Step 1: `(0x69 >> 5) & 1`. Shift right by the position, then keep only the bottom bit. Step 2: `| bit`. Shift the running value left to make room, then put the new bit in position 0. Step 3: `bit << j`. The j-th bit read lands at position $j$.
>
> (b) **0x69, the letter `i`.** This matches the bits written MSB-first, so Step 2 reconstructs the original byte.
>
> (c) **0x96 (150).** The bits `0,1,1,0,1,0,0,1` read LSB-first land at positions 0 through 7, so the set bits are at positions 1, 2, 4, and 7, which is $2 + 4 + 16 + 128 = 150$. This matches the `1296` you saw earlier (the second byte is `96`).
>
> Position 5 of `0x69` is 1 (`0x69` is `0b01101001`).

---

### Boundary Conditions & Failure Modes

| Symptom | Cause | Fix |
| --- | --- | --- |
| Result is 16 or 128 instead of 1 | Masked without shifting | Add `>> k` before `& 1`, or compare with `!= 0` |
| Reads the *wrong* bit | Counted positions from 1, or from the left | Positions start at 0 on the right |
| Output is garbage text | Wrong packing order for this embedder | Pack both orders, compare with a known answer |
| Last bits are missing | Total bit count is not a multiple of 8 | The code above drops the leftover bits. Pad or record how many were dropped |
| Packer passes `H` but fails a longer test | Bug only visible with a second byte | Test at least 2 bytes, not 1 |

**Failed path (wrong hypothesis): "flipping the LSB visibly changes a pixel."**  
Test it with arithmetic. An 8-bit pixel can hold 256 values, so the largest change is 255. Flipping the LSB changes a value by 1:

$$
\frac{1}{255} \approx 0.0039 = 0.39\%
$$

Take pixel 200 (`0b11001000`). Flipping its LSB gives 201, which you cannot see. Flipping its MSB gives $200 \oplus 128 = 72$, a change of $128/255 \approx 50\%$, which is obvious. *Evidence that kills the hypothesis:* the LSB flip is 128 times smaller than the MSB flip. **Consequence:** you cannot find LSB-hidden data by looking, so you must read the plane numerically. That is why this unit exists.

**Misconception 2: "bit order is a universal convention."** The `H` test above showed that both orders are valid and give different bytes. Whoever wrote the embedding tool chose one. Treat the order as a parameter you test, not an assumption you inherit.

**Stop-and-re-triage trigger.** Your packing function still fails a known-answer test after 3 attempts. **Do this, not another tweak:** on paper, take two bytes, say `0x48` and `0x69`. Write their 16 bits in a row, then write what each packer should do to the first 8 of them, one bit at a time. Compare to your code line by line.

**Limits of this unit.** Reading a plane is mechanical. Whether a plane contains a message is a separate question for later units. This unit does not tell you *which* bytes of a file are pixels or in what order the channels sit.

---

### Exit Check (Unassisted Problem & Transfer)

*Reason before running:* the PDF header `%PDF-1.7` is 8 ASCII bytes. Working by hand first checks that you can predict before you compute.

> [!question] Unassisted problem  
> Take the 8 bytes of `%PDF-1.7` (`25 50 44 46 2D 31 2E 37`). Extract bit 0 of each byte to form a list of 8 bits (this is plane 0 of those bytes). **By hand,** predict the byte you get packing it MSB-first and the byte you get packing it LSB-first. Then write a Python function from scratch (no copying) that does both, and confirm your predictions.

> [!check]- Answer & Why  
> The low bits are the final binary digit of each byte. `0x25` is `00100101` so 1; `0x50` is `01010000` so 0; `0x44` is `01000100` so 0; `0x46` is `01000110` so 0; `0x2D` is `00101101` so 1; `0x31` is `00110001` so 1; `0x2E` is `00101110` so 0; `0x37` is `00110111` so 1.
>
> The bit list is `[1,0,0,0,1,1,0,1]`.
>
> - **MSB-first:** `10001101` = **0x8D** (141).
> - **LSB-first:** positions 0, 4, 5, 7 are set, so $1 + 16 + 32 + 128 =$ **0xB1** (177).
>
> Observed output when run (Ubuntu 24.04.5, Python 3.12.3; your Debian image should match [Inference]): `pdf lsb plane [1, 0, 0, 0, 1, 1, 0, 1] 8d b1`.
>
> The two answers differ, which is the point: the order is a parameter. Note that this byte is not a message. It only exercises the mechanics.

> [!question] Transfer  
> The byte sequence is now the 8 PNG signature bytes `89 50 4E 47 0D 0A 1A 0A`, and you want **plane 1** (bit position 1), not plane 0. Predict the packed byte for both orders. Would the same code also work on the sample bytes of an 8-bit audio file? What would change?

> [!check]- Answer & Why  
> Bit 1 of each byte: `0x89` (`...1001`) gives 0; `0x50` (`...0000`) gives 0; `0x4E` (`...1110`) gives 1; `0x47` (`...0111`) gives 1; `0x0D` (`...1101`) gives 0; `0x0A` (`...1010`) gives 1; `0x1A` (`...1010`) gives 1; `0x0A` gives 1. The bit list is `[0,0,1,1,0,1,1,1]`.
>
> - **MSB-first:** `00110111` = **0x37** (55).
> - **LSB-first:** positions 2, 3, 5, 6, 7 are set, so $4 + 8 + 32 + 64 + 128 =$ **0xEC** (236).
>
> Yes, the same code works on audio. Audio is amplitude sampled over time, and in an 8-bit file each sample is one byte. The code reads bits from bytes and does not care whether those bytes are pixels or samples. What changes is **where the bytes come from** and which bytes in the file hold samples. Finding that boundary requires reading the file's header, which is the next unit.

---

### Retention Anchors

**Decision triggers**

- You need bit $k$ of a byte: use `(x >> k) & 1`.
- You are converting a bit stream to bytes with no known order: pack both and compare to a known answer before trusting either.
- A command is about to run: write one sentence saying why, first.
- Packing fails 3 times: stop, go to paper with 2 bytes.

**Invariants**

- Positions are counted from 0 at the right. Weight at position $k$ is $2^k$.
- `x & mask` gives $0$ or $2^k$, never "1" unless $k=0$.
- Same bits plus a different order gives a different byte.
- LSB change $= 1$, MSB change $= 128$, on a 0–255 scale.

**Common error traps**

- Counting positions from the left, or starting at 1.
- Forgetting the shift and reading 16 or 128 as "something is wrong".
- Assuming an order because "that's how everyone does it".
- Testing the packer on 1 byte only, so a shift bug in the second byte never shows.
- Concluding that a plane holds a message just because you can extract it.

**Next:** ch00.it03, *Reading a Binary Header by Offset*, which tells you where in a real file those pixel and sample bytes begin.
