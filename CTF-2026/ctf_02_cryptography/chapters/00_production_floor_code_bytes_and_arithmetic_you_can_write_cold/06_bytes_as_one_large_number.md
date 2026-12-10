## Bytes as One Large Number

### Advance Organizer

**Where you are.** This is Unit 6 of Chapter 0, "Production Floor: Code, Bytes and Arithmetic You Can Write Cold". Chapter 0 gets you ready for CTF 02, Cryptography. By the end of it you should be able to look at a crypto challenge and recover the plaintext with code you wrote yourself.

**Two refreshers you need.**

- *Wraparound Arithmetic on Bytes (ch00.it04):* adding two bytes keeps only the remainder after dividing by 256, so $255 + 1$ wraps to $0$.
- *Struct packing and endianness (CTF01):* byte order says which end of a byte string counts as the "big" end. Big-endian puts the most significant byte first.

**The problem this unit solves.** Many crypto challenges do their math on integers, but the data arrives as bytes. Sometimes the reverse happens and you are handed a huge number that is secretly a message. If you convert carelessly, you lose a byte or flip an order and get something that looks plausible but is wrong. You will leave able to convert by hand and to predict what a wrong order or a wrong length does.

**New in this unit (three ideas):** byte string to big integer, bit length, and the notation $a^e \bmod n$.

> [!question] Entry Prediction  
> The bytes `HEL` (hex `48 45 4c`) can be read as one number in two ways. In the first, the first byte is the big end (big-endian). In the second, the first byte is the small end (little-endian). Predict which number is larger and roughly by how much. Give one sentence of why.
>
> > [!check]- Answer & Why  
> > Little-endian is larger. It gives 4,998,472 against 4,736,332 for big-endian, a gap of 262,140 or about 5.5%. The byte in the biggest place dominates the total. Reversing the order swaps `H` (72) and `L` (76) between the biggest and smallest places, and `E` stays in the middle either way. The numbers end up close only because 72 and 76 are close. A wrong byte order does not usually give a number that is obviously wrong. It gives a plausible number that decodes to garbage. These values are verified below.

### Concrete-to-Abstract Model

**Concrete case.** Ordinary decimal works in columns worth 1, 10, 100, 1000. The number 4,736 means $4\cdot1000 + 7\cdot100 + 3\cdot10 + 6$. A byte is one digit that runs 0–255, so the columns are worth 1, 256, 65,536 and so on. That is the same wraparound at 256 you already know, now used as a column width.

|  | `H` | `E` | `L` |
| --- | --- | --- | --- |
| byte value | 72 | 69 | 76 |
| column value | $256^2 = 65{,}536$ | $256^1 = 256$ | $256^0 = 1$ |
| contribution | 4,718,592 | 17,664 | 76 |

Add the last row: $4{,}718{,}592 + 17{,}664 + 76 = 4{,}736{,}332$. That is `HEL` read big-endian.

**Structure.** The diagram shows the round trip and where information is lost.

```mermaid
flowchart LR
  B["bytes: 48 45 4c<br/>(count k = 3 known here)"] -->|"read as base-256 digits<br/>byte order chosen"| N["integer N = 4736332<br/>digits kept, count k not stored"]
  N -->|"write back as base-256 digits<br/>you supply k and byte order"| B2["bytes: 48 45 4c"]
  N -.->|"k omitted: shortest form only"| S["leading 00 bytes are not recovered"]
```

**Invariant.** For $k$ bytes $b_0, b_1, \dots, b_{k-1}$ read big-endian:

$$
N = b_0\cdot 256^{k-1} + b_1\cdot 256^{k-2} + \dots + b_{k-1}, \qquad 0 \le N < 256^k
$$

The integer stores the digits and their order. It does not store how many digits you started with. Everything else in this unit follows from that.

**Bit length.** The *bit length* of $N$ is how many binary digits it takes with no leading zeros. In binary, `0x48` is `0100 1000`. The leading `0` doesn't count, so it contributes 7 bits. `HEL` is 7 + 8 + 8 = 23 bits. Bytes needed is $\lceil \text{bits}/8 \rceil$, where $\lceil\ \rceil$ means "round up". So 23 bits needs $\lceil 23/8 \rceil = 3$ bytes.

**Modular exponentiation notation.** The notation $a^e \bmod n$ means "raise $a$ to the power $e$, then keep the remainder after dividing by $n$". For example, $2^{10} \bmod 1000 = 1024 \bmod 1000 = 24$. Python writes this as `pow(a, e, n)`, and the observed output shows it matches `(a**e) % n`. It connects to your byte wraparound because a $k$-byte integer wraps at $256^k$: $(\texttt{0xFFFFFF} + 1) \bmod 256^3 = 0$. Later chapters do most of their arithmetic modulo a large $n$, so the notation matters even though this unit only uses it for small cases.

### Worked → Faded Practice + Misconception Repair

#### Worked example: a real, archived artifact

**Artifact.** CryptoHack's *Bytes and Big Integers* (10 pts) in the Introduction course and the General → Encoding category. CryptoHack is a permanent public training archive, not a live contest. The challenge text shows its own illustration: message `HELLO` has ASCII bytes `[72, 69, 76, 76, 79]`, hex `0x48454c4c4f`, and decimal `310400273487`. It then asks you to convert a long decimal integer back into a message.

I do not reproduce that integer or its flag here. Fetch it yourself after this unit, because that is your unaided step.

**Detection: what tells you this applies.**

- The challenge says "message → number".
- It shows a hex value next to a large decimal value.
- Or the source calls `bytes_to_long`, `long_to_bytes` or `int.from_bytes`.

**Decision, with alternatives rejected:**

| Candidate reading of `310400273487` | Verdict | Evidence |
| --- | --- | --- |
| Base-256 digits (bytes as one number) | **Use this** | The challenge's own illustration pairs it with `0x48454c4c4f`. |
| Decimal text treated as hex pairs | Rejected | `bytes.fromhex("310400273487")` gave `b"1\x04\x00'4\x87"`, which is not text. |
| One character per decimal digit | Rejected | 12 digits can only make 12 characters, but the illustration says 5 (`HELLO`). |

**Commands.**

- **Environment (observed):** Ubuntu 24.04.5 LTS container, `python3` 3.12.3, standard library only.
- **On your lab image:** Debian/Kali `python3` should behave the same. `int.from_bytes` and `int.to_bytes` are core CPython, so I expect no difference, but record `python3 --version` in your own transcript.

```python
m = b"HELLO"
n = int.from_bytes(m, "big")
print("HELLO big    :", n, hex(n))
print("HELLO little :", int.from_bytes(m, "little"))
print("HEL big      :", int.from_bytes(b"HEL", "big"), hex(int.from_bytes(b"HEL","big")))
print("HEL little   :", int.from_bytes(b"HEL", "little"), hex(int.from_bytes(b"HEL","little")))
x = int.from_bytes(b"HEL","big")
print("bit_length(HEL):", x.bit_length())
print("back 3 big   :", x.to_bytes(3,"big"))
print("back 3 little:", x.to_bytes(3,"little"))
try:
    print(x.to_bytes(2,"big"))
except OverflowError as e:
    print("OverflowError:", e)
```

Observed output:

```text
HELLO big    : 310400273487 0x48454c4c4f
HELLO little : 340582483272
HEL big      : 4736332 0x48454c
HEL little   : 4998472 0x4c4548
bit_length(HEL): 23
back 3 big   : b'HEL'
back 3 little: b'LEH'
OverflowError: int too big to convert
```

**Reading the output.**

- Line 1 reproduces CryptoHack's printed `310400273487`.
- Lines 3 and 4 confirm your entry prediction.
- Writing back with the wrong order gives `LEH`.
- Asking for 2 bytes when 3 are needed fails loudly. That is the good case, because Python refuses to silently cut data.

Now reverse it from the number alone, as you would on the real challenge. Observed:

```python
N = 310400273487
print("N bit_length     :", N.bit_length(), "-> bytes", (N.bit_length()+7)//8)
print("N.to_bytes(5)    :", N.to_bytes(5,"big"))
print("N % 256          :", N % 256, chr(N % 256))
print("N % 256**3       :", N % 256**3, "LLO ->", int.from_bytes(b"LLO","big"))
print("N // 256**3      :", N // 256**3, "->", (N // 256**3).to_bytes(2,"big"))
```

```text
N bit_length     : 39 -> bytes 5
N.to_bytes(5)    : b'HELLO'
N % 256          : 79 O
N % 256**3       : 5000271 LLO -> 5000271
N // 256**3      : 18501 -> b'HE'
```

**Why the remainder works.** Dividing by 256 leaves the last column, which is the last byte. Dividing by $256^3$ leaves the last three columns, which are `LLO`. Integer division by $256^3$ discards those three columns and leaves `HE`. That is the remainder operation you already own, acting on columns of bytes.

> [!question] Faded step  
> Hand-convert `ELL` (`45 4c 4c`, the middle three bytes of `HELLO`), big-endian. The first term is done for you: $69 \cdot 65{,}536 = 4{,}521{,}984$. Finish it: $76 \cdot ___ + 76 = ___$. Then give the total and the bit length's byte count.
>
> > [!check]- Answer & Why  
> > $76 \cdot 256 = 19{,}456$, and adding the final $76$ gives $19{,}532$. The total is $4{,}521{,}984 + 19{,}532 = 4{,}541{,}516$, which matches the observed value for `ELL`. The top byte is `0x45` = `0100 0101`, so 7 significant bits plus 16 is 23 bits, which needs $\lceil 23/8 \rceil = 3$ bytes. The middle column is worth 256 because each step toward the big end multiplies by one more 256.

**Timebox for a novice:** 10 minutes. Spend about 3 on the hand conversion and about 7 running and checking. **Stop and re-triage if** the output is not printable text after trying both byte orders and one length correction. Re-triage here means stopping, going back to the artifact and asking where this number came from, rather than trying a third conversion.

#### Misconception repair

**Wrong hypothesis.** "Converting an integer back to bytes preserves leading zero bytes automatically, so `long_to_bytes(bytes_to_long(x)) == x`."

**Real artifact that tests it.** RFC 8017 (PKCS #1 v2.2) defines two conversion functions. OS2IP turns a byte string (the RFC says "octet string") into an integer. I2OSP turns an integer back into bytes of an intended length. Its RSAES-PKCS1-v1_5 encoding lays out a block as `EM = 0x00 || 0x02 || PS || 0x00 || M`, which always starts with a zero byte (see §7.2.1; the layout is also quoted in the GNU Crypto API docs). The first two bytes `00 02` are the zero-prefixed input.

**Commands.**

- **Environment (observed):** same Ubuntu 24.04.5 container, `python3` 3.12.3, plus `pycryptodome` 4.7.0, which provides `Crypto.Util.number`.
- **Install:** `pip install pycryptodome` (version observed: 4.7.0).

```python
from Crypto.Util.number import bytes_to_long, long_to_bytes
h = b"\x00\x02"
v = int.from_bytes(h,"big")
print("int:", v, "bit_length:", v.bit_length(), "len(back minimal):", len(v.to_bytes((v.bit_length()+7)//8,"big")))
print("pycryptodome long_to_bytes:", long_to_bytes(bytes_to_long(h)), "len", len(long_to_bytes(bytes_to_long(h))))
print("long_to_bytes blocksize=2 :", long_to_bytes(bytes_to_long(h), 2))
print("to_bytes(2,'big')         :", v.to_bytes(2,"big"))
print("roundtrip equal? :", long_to_bytes(bytes_to_long(h)) == h, len(h), len(long_to_bytes(bytes_to_long(h))))
```

```text
int: 2 bit_length: 2 len(back minimal): 1
pycryptodome long_to_bytes: b'\x02' len 1
long_to_bytes blocksize=2 : b'\x00\x02'
to_bytes(2,'big')         : b'\x00\x02'
roundtrip equal? : False 2 1
```

**Verdict.** The hypothesis is killed by the last line. The input was 2 bytes and the output was 1 byte, so `==` is `False`. A leading zero byte adds $0 \cdot 256^{k-1}$ to the sum, so it leaves no trace in $N$. The integer is just 2.

**The fix.** Supply the length yourself with `to_bytes(k, "big")`, where $k$ comes from the artifact. Here the length is the RFC's block size. `long_to_bytes`'s `blocksize` argument pads up to a multiple of that size, so it only gave the right answer above because 2 divides evenly. Use `to_bytes` when you know the exact length.

### Exit Check (Production & Transfer)

> [!question] Q1: Causal explanation  
> Explain in two sentences why `int.to_bytes` needs a length argument but `int.from_bytes` does not. Then predict what `(0).to_bytes(1,"big")` returns and why that case is not a counterexample.
>
> > [!check]- Answer & Why  
> > `from_bytes` sees every byte, so the count is simply the length of its input. `to_bytes` receives only the integer, which does not store how many columns it was written in, so you must say how many you want. Leading `00` bytes add nothing to the sum, so they can only be restored by naming the length. `(0).to_bytes(1,"big")` returns `b'\x00'`. It is no counterexample because the length 1 was given, so the single zero column is written out explicitly. That case is also why zero has bit length 0 yet still needs at least one byte to print.

> [!question] Q2: Novel application  
> Suppose an RSAES-PKCS1-v1_5 block is $k = 256$ bytes and starts `00 02`. Without running anything, predict its bit length, then how many bytes minimal conversion returns, and then what length you must pass to restore the block.
>
> *Check yourself afterwards:* I built a demonstration block in my sandbox following the RFC layout. The padding bytes came from `os.urandom` and the message was `HELLO`. It is not a captured challenge value. Observed: length 256, bit length 2034, round trip through `long_to_bytes(bytes_to_long(em))` has length 255.
>
> > [!check]- Answer & Why  
> > The first byte `00` adds no bits. The second byte `02` is `0000 0010`, which has 2 significant bits. The remaining 254 bytes add $254 \times 8 = 2032$ bits. That totals 2034 bits, matching the observation. Minimal conversion needs $\lceil 2034/8 \rceil = \lceil 254.25 \rceil = 255$ bytes, so a leading byte is lost. To restore the block, pass $k = 256$ to `to_bytes(256, "big")`. The bit length gives you a quick consistency check. If it is not 2034, the block did not start `00 02`.

### Retention Anchors

**Core primitives**

- `int.from_bytes(b, "big")` and `n.to_bytes(k, "big")`: read the columns and write the columns back.
- Place values are $256^{k-1}, \dots, 256^1, 256^0$, and $N = \sum b_i \cdot 256^{k-1-i}$.
- Bit length counts binary digits with no leading zeros, and bytes needed is $\lceil \text{bits}/8 \rceil$.
- $a^e \bmod n$ is `pow(a, e, n)`: power first, then remainder.

**Causal edges**

- A zero byte contributes $0 \cdot 256^j$, so it disappears from the number, and that is why the length must travel separately.
- Byte order decides which byte lands in the biggest column, so a wrong order gives a different, plausible-looking number.
- `N % 256**j` keeps the last $j$ bytes and `N // 256**j` keeps the rest. This is your byte remainder operation applied to columns.

**Boundary conditions**

- Too small a length raises `OverflowError`, but too large a length silently pads zeros on the left.
- The round trip is exact only when you supply the original length and order.
- After two byte orders and one length correction with no printable text, stop and re-read the artifact instead of trying more conversions.

**Your unaided task.** Open CryptoHack's *Bytes and Big Integers*. Using only `int.to_bytes` and the bit-length rule, write the conversion yourself and recover the message. Do not use a wrapper.

**Next:** Unit 7 (ch00.it07), Counting Before Computing.
