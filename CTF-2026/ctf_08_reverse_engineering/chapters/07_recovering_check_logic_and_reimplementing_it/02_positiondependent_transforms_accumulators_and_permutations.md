## Position-Dependent Transforms, Accumulators and Permutations

### Advance Organizer

[Unverified] Treat this whole unit as labeled. "Observed" below means I compiled and ran it in the authoring sandbox. Everything else carries an inline tag.

**Goal.** A check loop looks like "transform each byte, then compare with a stored array." Decide from its trace which of three shapes it has:

- **Index-dependent:** the transform changes with the position $i$.
- **Permutation:** bytes move to different positions.
- **Accumulator:** a value survives from one iteration to the next.

Then pick the matching inverse and reject the other two.

**Refresher (ch07.it01).** You located the expected-bytes array and the loop, wrote the function that undoes one byte, and checked it against the binary. That only works when every byte is transformed the same way, alone, in place.

**Why this order.** We need "the transform can depend on $i$" first, because it changes the inverse function but not the program's shape. Then "bytes can move," because it changes where you look. Last comes "bytes can remember," because it breaks the one-byte-at-a-time habit itself. Each step adds one thing to track.

**Prerequisite check.** If `add DWORD PTR [rbp-0x4],0x1` / `cmp` / `jle` back to the top doesn't read as "counter, test, repeat," revisit ch03.it03 before continuing.

**Timebox (novice):** 90 minutes total.

| Phase | Time |
| --- | --- |
| Read worked examples | 30 |
| Faded example | 20 |
| Exit check | 30 |
| Review | 10 |

**Stop and re-triage if** you cannot state which of the three shapes you have after 20 minutes. Then add the one-byte-change test below.

**Artifacts used** (all retired):

- picoCTF 2019 `reverse_cipher` is an ELF `rev` plus a ciphertext file `rev_this`. Its loop subtracts 2 at odd positions and adds 5 at even ones. The transformed range is indexes 8 through 22. One write-up reports the binary is not stripped. [reverse cipher +2](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/reverse-engineering/reverse-cipher.html)
- picoCTF 2019 `vault-door-3` is Java source. It fills a buffer with several loops that read the password at different index formulas. [neocities](https://shukularuni.neocities.org/guide/ctf/picoctf/reverse/vault-door-3.html)
- RARCTF 2021 `verybabyrev`: the write-up describes each compared byte as the previous compared byte XORed with the next flag byte. [Unverified] I did not obtain that binary. Its constants never appear below. [ctftime](https://ctftime.org/writeup/29754)
- picoCTF 2019 `vault-door-7` is used in the transfer check.

**Instance variance.** picoCTF gave each account its own constants:

- Public `vault-door-3` write-ups show different scrambled strings. [johantannh.github.io +2](https://johantannh.github.io/picoctf2019-writeup/reversing)
- Public `reverse_cipher` write-ups show different flags. [github](https://nightxade.github.io/ctf-writeups/writeups/1337/picoCTF/reverse-engineering/reverse-cipher.html)[watchguard](https://watchguard.com/node/96401)

Never copy a flag from a write-up. Re-derive it.

**Native analogues.** `rc`, `vd3`, `acc` and `sum` are C programs I wrote, not the original binaries.

- `rc` and `vd3` reproduce the logic and constants published in write-ups.
- `acc` and `sum` use my own constants. Their plaintexts are training strings, not flags.
- [Unverified] I did not compare their machine code with the originals.

#### Setup (once)

**Base image:** course target is `debian:12`. Captured on Ubuntu 24.04.5 LTS with gcc 13.3.0, GNU objdump (binutils 2.42) and Python 3.12.3. [Unverified] Debian 12 ships older gcc and binutils, so instruction choice and addresses may differ. Re-read addresses from your own `objdump`. [Unverified] On Debian, `apt-get install -y gcc libc6-dev binutils python3` should provide the tools; I could not run it (no network).

```bash
mkdir -p ~/u29 && cd ~/u29
cat > rc.c <<'EOF'
#include <stdio.h>
#include <string.h>
static const unsigned char want[24] = "picoCTF{w1{1wq84fb<1>49}";
__attribute__((noinline)) int check(const char *s){
  unsigned char buf[24];
  if (strlen(s)!=24) return 0;
  for (int i=0;i<24;i++){
    unsigned char c = s[i];
    if (i>=8 && i<=22) c = (i&1) ? c-2 : c+5;
    buf[i]=c;
  }
  return memcmp(buf,want,24)==0;
}
int main(int argc,char**argv){ if(argc<2) return 2; int ok=check(argv[1]); puts(ok?"OK":"NO"); return !ok; }
EOF
cat > vd3.c <<'EOF'
#include <stdio.h>
#include <string.h>
__attribute__((noinline)) int check(const char *p){
  char b[32]; int i;
  if (strlen(p)!=32) return 0;
  for (i=0;i<8;i++)   b[i]=p[i];
  for (;i<16;i++)     b[i]=p[23-i];
  for (;i<32;i+=2)    b[i]=p[46-i];
  for (i=31;i>=17;i-=2) b[i]=p[i];
  return memcmp(b,"jU5t_a_sna_3lpm12g94c_u_4_m7ra41",32)==0;
}
int main(int argc,char**argv){ if(argc<2) return 2; int ok=check(argv[1]); puts(ok?"OK":"NO"); return !ok; }
EOF
cat > shim.c <<'EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <dlfcn.h>
#include <string.h>
int memcmp(const void*a,const void*b,size_t n){
  int (*real)(const void*,const void*,size_t)=dlsym(RTLD_NEXT,"memcmp");
  if(n>=17){ const unsigned char*x=a,*y=b; fprintf(stderr,"got : ");
    for(size_t i=0;i<n;i++)fprintf(stderr,"%02x",x[i]); fprintf(stderr,"\nwant: ");
    for(size_t i=0;i<n;i++)fprintf(stderr,"%02x",y[i]); fprintf(stderr,"\n"); }
  return real(a,b,n);
}
EOF
F="-O0 -fno-pie -no-pie -fcf-protection=none -fno-stack-protector"
gcc $F -o rc rc.c && gcc $F -o vd3 vd3.c && gcc -shared -fPIC -o shim.so shim.c -ldl
```

Observed output: none (silence is success). The flags give fixed addresses and no `endbr64` noise. The shim is the LD_PRELOAD tool from earlier: it prints both `memcmp` buffers, so you can see the transformed input next to the expected bytes.

---

> [!question] Entry Prediction  
> From ch07.it01 you have one reflex: take the expected array and undo "the" per-byte transform. Suppose a loop computes `c + 5` when $i$ is even and `c - 2` when $i$ is odd (positions 8 to 22), and you apply only the even-position undo, `c - 5`, to every byte. Predict what the recovered string looks like. Take the expected byte at index 9, `0x31`.

> [!check]- Answer & Why  
> Even positions come out right and odd positions come out wrong, so the string alternates between correct and garbled characters. At index 9 the true input is `0x33` (`'3'`), because the odd path subtracted 2. Your `c - 5` gives `0x31 - 5 = 0x2c` (`','`). The error is exactly $5+2=7$ below the truth.
>
> The lesson: a single inverse function is only valid if the forward transform had a single behavior. When the forward behavior depends on $i$, the inverse must read $i$ too.

---

### Conceptual Why + Worked Example

#### Three questions that pick the pattern

Every loop in this unit has the same skeleton: read `s[?]`, compute, write `buf[?]`. The three patterns differ in only three places. Ask the questions in this order, because the earlier ones are cheaper to answer from the disassembly:

1. **Where does it write versus where did it read?** Compare the two address expressions. Different means permutation.
2. **Is a slot read before it is written inside the body, and set before the loop?** That slot is an accumulator.
3. **Does arithmetic or a branch read $i$?** Then the transform is index-dependent.

```mermaid
flowchart TD
  L["Loop found: reads s[...], writes buf[...]"] --> Q1{"Read index and write index the same formula in i?"}
  Q1 -- "No (e.g. 23-i vs i)" --> P["PERMUTATION: tabulate source index per output slot, invert the table"]
  Q1 -- "Yes" --> Q2{"A slot read in the body before it is written, and set before the loop?"}
  Q2 -- "Yes" --> A["ACCUMULATOR: invert front to back using the previous OUTPUT"]
  Q2 -- "No" --> Q3{"Does an instruction or branch read i?"}
  Q3 -- "Yes" --> I["INDEX-DEPENDENT: per-byte inverse that takes i"]
  Q3 -- "No" --> B["Plain per-byte transform: ch07.it01"]
```

Reading the diagram: each "No" falls through to a cheaper explanation. A "Yes" is the signal that triggers a different inversion strategy.

When the code is unclear, use the one-byte-change test. It is the tie-breaker the 20-minute rule asks for. Feed two inputs that differ in one byte and see which output bytes move:

| One input byte changed | Which output bytes change | Pattern |
| --- | --- | --- |
| position $p$ | only output $p$ | index-dependent or plain (check the code for $i$) |
| position $p$ | only output $q \ne p$ | permutation |
| position $p$ | output $p$ and every later one | accumulator |

#### Worked Example A: index-dependent (analogue of `reverse_cipher`)

**Base image:** as in Setup. First the one-byte test on `rc`. Both inputs are 24 characters, and the second changes only index 12 (`A` to `B`).

```bash
LD_PRELOAD=./shim.so ./rc 'picoCTF{AAAAAAAAAAAAAAA}' 2>&1 | head -1
LD_PRELOAD=./shim.so ./rc 'picoCTF{AAAABAAAAAAAAAA}' 2>&1 | head -1
```

Observed output:

```
got : 7069636f4354467b463f463f463f463f463f463f463f467d
got : 7069636f4354467b463f463f473f463f463f463f463f467d
```

Exactly one output byte moved, at the same position: byte 12, `0x46` to `0x47`. That excludes accumulator and permutation. The remaining question is whether the code reads $i$. Observed disassembly of `check` (`objdump -d -M intel --no-show-raw-insn rc`), loop body only:

```
401174: mov    eax,DWORD PTR [rbp-0x4]
401177: movsxd rdx,eax
40117a: mov    rax,QWORD PTR [rbp-0x28]
40117e: add    rax,rdx
401181: movzx  eax,BYTE PTR [rax]
401184: mov    BYTE PTR [rbp-0x5],al
401187: cmp    DWORD PTR [rbp-0x4],0x7
40118b: jle    4011b0
40118d: cmp    DWORD PTR [rbp-0x4],0x16
401191: jg     4011b0
401193: mov    eax,DWORD PTR [rbp-0x4]
401196: and    eax,0x1
401199: test   eax,eax
40119b: je     4011a6
40119d: movzx  eax,BYTE PTR [rbp-0x5]
4011a1: sub    eax,0x2
4011a4: jmp    4011ad
4011a6: movzx  eax,BYTE PTR [rbp-0x5]
4011aa: add    eax,0x5
4011ad: mov    BYTE PTR [rbp-0x5],al
4011b0: mov    eax,DWORD PTR [rbp-0x4]
4011b3: cdqe
4011b5: movzx  edx,BYTE PTR [rbp-0x5]
4011b9: mov    BYTE PTR [rbp+rax*1-0x20],dl
4011bd: add    DWORD PTR [rbp-0x4],0x1
4011c1: cmp    DWORD PTR [rbp-0x4],0x17
4011c5: jle    401174
```

Now the line-by-line trace. I recorded it with a small single-step tracer I wrote with `ptrace` (gdb is not installed in my sandbox). It prints registers and two stack slots before each instruction runs, for the iteration $i=9$, run on `picoCTF{r3v3rs36ad73964}`. That flag is the one published in a write-up, and I confirmed it encodes to the expected array.

Slot map, read from the code: `[rbp-0x4]` is $i$, `[rbp-0x5]` is `c`, `[rbp-0x28]` is the saved pointer `s`, and `buf` starts at `rbp-0x20`.

| Addr | Instruction | State before (rax, i, c) | What happens |
| --- | --- | --- | --- |
| 401174 | `mov eax,[rbp-4]` | `0x8`, 9, `0x77` | Load $i$ into eax → 9. (`c=0x77` is left over from iteration 8: `'r'+5`.) |
| 401177 | `movsxd rdx,eax` | `0x9` | Widen to 64 bits: rdx = 9. |
| 40117a | `mov rax,[rbp-0x28]` | `0x9` | rax = `s`, the input pointer. |
| 40117e | `add rax,rdx` | `…7c31` | rax = `s+9`. |
| 401181 | `movzx eax,BYTE [rax]` | `…7c3a` | Load one byte, zero-fill the rest: `0x33` = `'3'` = `s[9]`. |
| 401184 | `mov [rbp-5],al` | `0x33` | `c = 0x33`. |
| 401187 | `cmp [rbp-4],7` | 9, `c=0x33` | Compare 9 with 7. |
| 40118b | `jle 4011b0` | 9 | 9 ≤ 7 is false, so fall through (next address observed: 40118d). |
| 40118d | `cmp [rbp-4],0x16` | 9 | Compare 9 with 22. |
| 401191 | `jg 4011b0` | 9 | 9 > 22 is false, so fall through. Range 8 to 22 confirmed. |
| 401193 | `mov eax,[rbp-4]` | `0x33` | eax = 9. |
| 401196 | `and eax,1` | `0x9` | eax = 1 (the lowest bit of $i$: odd). |
| 401199 | `test eax,eax` | `0x1` | ZF = 0 (derived). |
| 40119b | `je 4011a6` | `0x1` | ZF=0, so not taken. Odd path (next observed: 40119d). |
| 40119d | `movzx eax,[rbp-5]` | `0x1` | eax = `c` = `0x33`. |
| 4011a1 | `sub eax,2` | `0x33` | eax = `0x31`. |
| 4011a4 | `jmp 4011ad` | `0x31` | Skip the even path's `add 5`. |
| 4011ad | `mov [rbp-5],al` | `0x31` | `c = 0x31`. |
| 4011b0 | `mov eax,[rbp-4]` | c=`0x31` | eax = 9. |
| 4011b3 | `cdqe` | `0x9` | Widen eax to rax: 9. |
| 4011b5 | `movzx edx,[rbp-5]` | `0x9` | rdx = `0x31`. |
| 4011b9 | `mov [rbp+rax-0x20],dl` | rdx=`0x31` | `buf[9] = 0x31`. |
| 4011bd | `add [rbp-4],1` | i=9 | i = 10. |
| 4011c1 | `cmp [rbp-4],0x17` | i=10 | Compare 10 with 23. |
| 4011c5 | `jle 401174` | i=10 | Taken: backward jump, the loop. |

Even-path check at $i=10$ (observed): `c` is `0x76`. The even branch (`je` taken to 4011a6) runs `add eax,5` and gives `0x7b`, which is the expected byte at index 10 (`'{'`).

**Decisions from the trace:**

- **Question 1:** Read index and write index are both $i$ (`add rax,rdx` with rdx = $i$; store at `rbp+rax-0x20` with rax = $i$). Not a permutation.
- **Question 2:** `c` looks like state because row 1 shows a leftover `0x77`. But it is written at 401184 before it is read at 40119d, every iteration. A slot is an accumulator only if it is read before it is written. Not an accumulator.
- **Question 3:** `and eax,1` reads $i$. This is index-dependent.

The key is chosen by the index: `+5` for even and `-2` for odd. A branch inside the loop selects it, and it applies only to $8 \le i \le 22$.

Pseudo-C derived by hand from the trace, not decompiler output:

```c
for (i = 0; i <= 23; i++) {
    c = s[i];
    if (i > 7 && i <= 22)
        c = (i & 1) ? c - 2 : c + 5;
    buf[i] = c;
}
```

[Speculation] A decompiler will probably show something shaped like this. I did not run Ghidra here, so compare its output against your own trace.

The inverse mirrors the branch: even gives `c - 5`, odd gives `c + 2`, in range only, $\bmod\ 256$. Python 3.12.3:

```python
import subprocess
want = bytes.fromhex("7069636f4354467b77317b317771383466623c313e34397d")
a = bytes(((c-5 if i%2==0 else c+2) & 255) if 8<=i<=22 else c
          for i,c in enumerate(want))
print(a.decode())
print(subprocess.run(["./rc", a.decode()], capture_output=True, text=True).stdout.strip())
```

Observed output:

```
picoCTF{r3v3rs36ad73964}
OK
```

The `want` bytes are the second line the shim printed for `rc`. I confirmed the result against the binary's verdict.

Two related forms you may meet are `b ^ i` and `b + i*k`. [Inference] They should show the counter slot loaded and combined with the byte directly, instead of being tested with `and`. I did not build those variants in this unit. The inverse is the same idea: `s[i] = out[i] ^ i`, or `s[i] = out[i] - i*k` $\bmod\ 256$.

#### Worked Example B: permutation (analogue of `vault-door-3`)

The Java original uses four loops with different read formulas. `vd3` reproduces them in C using the scrambled string from two public write-ups. One-byte test on `vd3`, where the second input changes only index 10:

```bash
LD_PRELOAD=./shim.so ./vd3 '0123456789abcdefghijklmnopqrstuv' 2>&1 | head -1
LD_PRELOAD=./shim.so ./vd3 '0123456789Abcdefghijklmnopqrstuv' 2>&1 | head -1
```

Observed output:

```
got : 303132333435363766656463626139387568736a716c6f6e6d706b7269746776
got : 303132333435363766656463624139387568736a716c6f6e6d706b7269746776
```

Input byte 10 changed, and output byte 13 changed (`0x61` to `0x41`). One byte moved to a different position, so this is a permutation. Now the trace. In loop 2, the read address is not $i$, so look at one iteration, $i=10$, run on the derived solution below. The first row's `rax=9` is stale. Slot map: `[rbp-0x4]` is $i$, `[rbp-0x38]` is `p`, and `b` starts at `rbp-0x30`.

| Addr | Instruction | State before | What happens |
| --- | --- | --- | --- |
| 40119c | `mov eax,0x17` | i=10 | eax = 23. |
| 4011a1 | `sub eax,[rbp-4]` | rax=`0x17` | eax = 23 − 10 = `0xd` = 13. |
| 4011a4 | `movsxd rdx,eax` | rax=`0xd` | rdx = 13. |
| 4011a7 | `mov rax,[rbp-0x38]` | rdx=`0xd` | rax = `p`. |
| 4011ab | `add rax,rdx` | rax=`p` | rax = `p+13`. |
| 4011ae | `movzx edx,BYTE [rax]` | rax=`p+13` | rdx = `p[13]` = `0x5f` (`'_'`). |
| 4011b1 | `mov eax,[rbp-4]` | rdx=`0x5f` | eax = 10. |
| 4011b4 | `cdqe` | rax=`0xa` | rax = 10. |
| 4011b6 | `mov [rbp+rax-0x30],dl` | rax=10 | `b[10] = p[13]`. |
| 4011ba | `add [rbp-4],1` | i=10 | i = 11. |
| 4011be | `cmp [rbp-4],0xf` | i=11 | Compare 11 with 15. |
| 4011c2 | `jle 40119c` | i=11 | Taken. |

The decision: read address `0x17 - i` against write address `i`. The formulas differ, so this is a permutation by Question 1. The stored byte is a copy, not arithmetic, so there is nothing to invert except position.

Reading all four loops from the disassembly gives the table of which input index lands in each output slot:

| Loop | $i$ values | Read index |
| --- | --- | --- |
| 1 | 0 to 7 | $i$ |
| 2 | 8 to 15 | $23-i$ |
| 3 | 16, 18, … 30 | $46-i$ |
| 4 | 31, 29, … 17 | $i$ |

As a list, `src[output slot] = input index`: `[0..7, 15,14,13,12,11,10,9,8, 30,17,28,19,26,21,24,23,22,25,20,27,18,29,16,31]`. I checked it is a permutation: every number 0 to 31 appears exactly once.

Invert by writing each expected byte back to the input index it came from, `sol[src[i]] = target[i]`. Python 3.12.3:

```python
import subprocess
t = b"jU5t_a_sna_3lpm12g94c_u_4_m7ra41"
src = [None]*32
for i in range(8): src[i] = i
for i in range(8,16): src[i] = 23-i
for i in range(16,32,2): src[i] = 46-i
for i in range(31,16,-2): src[i] = i
print(sorted(src) == list(range(32)))
sol = [0]*32
for i,s in enumerate(src): sol[s] = t[i]
b = bytes(sol).decode(); print(b)
print(subprocess.run(["./vd3", b], capture_output=True, text=True).stdout.strip())
```

Observed output:

```
True
jU5t_a_s1mpl3_an4gr4m_4_u_c79a21
OK
```

The binary accepts my derived string, so I confirmed it for this instance. A different instance has a different target string and a different answer, but the same table.

---

### Faded Example

Sample `acc` is my analogue of the chain structure the `verybabyrev` write-up describes. Its constants are mine. Bytes in the check are 19 characters long, and the expected array is `6102614c284d204f6252635162566355625a63` (observed from the shim's `want:` line).

**Given (observed).** One-byte test: all `A`s versus a `B` at index 6.

```
got : 41004100410041004100410041004100410041
got : 41004100410042034203420342034203420342
```

Pre-loop and loop body of `check`, from objdump:

```
40116b: mov    rax,QWORD PTR [rbp-0x28]
40116f: movzx  eax,BYTE PTR [rax]
401172: mov    BYTE PTR [rbp-0x1],al
401175: movzx  eax,BYTE PTR [rbp-0x1]
401179: mov    BYTE PTR [rbp-0x20],al
40117c: mov    DWORD PTR [rbp-0x8],0x1
401185: mov    eax,DWORD PTR [rbp-0x8]
401188: movsxd rdx,eax
40118b: mov    rax,QWORD PTR [rbp-0x28]
40118f: add    rax,rdx
401192: movzx  eax,BYTE PTR [rax]
401195: xor    BYTE PTR [rbp-0x1],al
401198: mov    eax,DWORD PTR [rbp-0x8]
40119b: cdqe
40119d: movzx  edx,BYTE PTR [rbp-0x1]
4011a1: mov    BYTE PTR [rbp+rax*1-0x20],dl
4011a5: add    DWORD PTR [rbp-0x8],0x1
4011a9: cmp    DWORD PTR [rbp-0x8],0x12
4011ad: jle    401185
```

**Step 1 (done for you).** Slot map: `[rbp-0x8]` is $i$, `[rbp-0x28]` is `s`, `buf` starts at `rbp-0x20`. The loop starts at $i=1$ (line 40117c).

**Step 2 (done for you).** Question 1: reads use $i$ and writes use $i$, so not a permutation.

> [!question] Your steps  
> 3. Which slot is read before it is written inside the loop body, and where is it set before the loop? Is this an accumulator?  
> 4. Does the one-byte test agree? State what the second `got` line shows.  
> 5. Write the recurrence for `buf[i]`, including the first byte.  
> 6. Write the inverse. Which array supplies the "previous" value: the input, or the expected bytes? Why?  
> 7. Compute the input.

> [!check]- Answer & Why  
> **3.** The slot `[rbp-0x1]`. Line 401195 does `xor [rbp-0x1],al`, which reads it, and it is first set at 401172, before the loop, to `s[0]`. A slot that is read before written and survives across iterations is an accumulator.
>
> **4.** Changing index 6 changed output byte 6 and every byte after it (`00 41 00 …` became `42 03 42 03 …`). Bytes 0 to 5 were untouched. That is the accumulator signature. Running the same trace at $i=2$ with the real input (observed): `acc` is `0x02`, `al` is `0x63`, and after the `xor` `acc` is `0x61`.
>
> **5.** `out[0] = s[0]`, and for $i \ge 1$, `out[i] = out[i-1] XOR s[i]`. The accumulator `acc` is what gets stored, so `acc` after iteration $i-1$ equals `out[i-1]`.
>
> **6.** Since $\text{out}_i = \text{out}_{i-1} \oplus s_i$ and XOR undoes itself, $s_i = \text{out}_i \oplus \text{out}_{i-1}$ with $s_0 = \text{out}_0$. The previous value comes from the expected array, which holds every `out[i]`. You never need the previous input.
>
> **7.** Python 3.12.3, run against the binary:
>
> 
>
```python
import subprocess
w = bytes.fromhex("6102614c284d204f6252635162566355625a63")
s = bytes([w[0]] + [w[i]^w[i-1] for i in range(1,len(w))]).decode()
print(s, subprocess.run(["./acc", s], capture_output=True, text=True).stdout.strip())
```
>
> Observed output: `acc-demo-0123456789 OK`.
>
> To reproduce the binary (base image as in Setup):
>
> 
>
```c
#include <stdio.h>
#include <string.h>
static const unsigned char want[19] = {0x61,0x02,0x61,0x4c,0x28,0x4d,0x20,0x4f,0x62,0x52,0x63,0x51,0x62,0x56,0x63,0x55,0x62,0x5a,0x63};
__attribute__((noinline)) int check(const char *s){
  unsigned char buf[19]; unsigned char acc;
  if (strlen(s)!=19) return 0;
  acc = s[0]; buf[0]=acc;
  for (int i=1;i<19;i++){ acc ^= (unsigned char)s[i]; buf[i]=acc; }
  return memcmp(buf,want,19)==0;
}
int main(int argc,char**argv){ if(argc<2) return 2; int ok=check(argv[1]); puts(ok?"OK":"NO"); return !ok; }
```

---

### Boundary Conditions & Failure Modes

**Failed path (the misconception this unit kills).**

- **Wrong hypothesis:** "Every check can be reversed one byte at a time, because each output byte depends only on its own input byte."
- **Evidence that kills it:** the `acc` experiment above. Changing one input byte at index 6 changed bytes 6 through 18 of the output, not just byte 6. A per-byte transform would have changed exactly one byte. The `sum` sample in the exit check shows the same thing.
- **The same hypothesis fails on `vd3` in a different way.** One change moved a byte to a different position, so applying "the inverse" at the same position would put `'_'` at index 10 instead of 13.

**Where the procedure breaks:**

| Situation | What goes wrong | What to do |
| --- | --- | --- |
| Table has a repeated or missing index | Two output slots read the same input byte, so information was lost | Stop. It is not a pure permutation. Re-read the loops. |
| Accumulator uses a step that destroys information (for example an `and` with a mask) | The inverse is not unique | Record what you have and re-triage. Do not guess. |
| Loop bounds read as `< 23` instead of `<= 22` | Off-by-one at the range edge | Re-read the `cmp` and the jump family (`jle` versus `jg`). |
| Forgetting $\bmod\ 256$ | Wrong bytes whenever the sum overflows | Mask with `& 255` in the inverse. |
| Seed skipped | First byte wrong | Check what `acc` holds before iteration 0 (here `s[0]`; in `sum` it is 0). |

[Inference] Patterns can stack. For example, a loop could add an index-dependent key and also carry an accumulator. If so, undo the layers in the reverse order they were applied, and re-run the one-byte test after each layer. I did not build a stacked sample.

[Unverified] I only built at `-O0`. At `-O2` the offsets hang off `rsp` and loops may be unrolled. I expect the three questions still apply, but I did not test that.

**Stop and re-triage if:**

- you cannot state the pattern after 20 minutes. Run the one-byte test.
- you have the pattern but no verified inverse after 30 more minutes. Re-check the slot map, the loop bounds and the seed.
- the binary still says `NO` after your inverse. Check bounds, mod 256, and the first element, in that order.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem: sample `sum`  
> **Base image:** as in Setup. Input length is 17. Expected bytes (observed shim `want:`): `73e85582e64bb8275495d71a5ea3e93078`. Loop body of `check` (observed objdump):
>
> 
>
```
401178: mov    eax,DWORD PTR [rbp-0x8]
40117b: movsxd rdx,eax
40117e: mov    rax,QWORD PTR [rbp-0x28]
401182: add    rax,rdx
401185: movzx  eax,BYTE PTR [rax]
401188: add    BYTE PTR [rbp-0x1],al
40118b: mov    eax,DWORD PTR [rbp-0x8]
40118e: cdqe
401190: movzx  edx,BYTE PTR [rbp-0x1]
401194: mov    BYTE PTR [rbp+rax*1-0x20],dl
401198: add    DWORD PTR [rbp-0x8],0x1
40119c: cmp    DWORD PTR [rbp-0x8],0x10
4011a0: jle    401178
```
>
> Shim runs (observed). All `A`; `B` at index 16; `B` at index 6:
>
> 
>
```
got : 4182c3044586c708498acb0c4d8ecf1051
got : 4182c3044586c708498acb0c4d8ecf1052
got : 4182c3044586c8094a8bcc0d4e8fd01152
```
>
> (a) Name the pattern and the evidence from both the code and the three runs. (b) Say which two patterns you reject and why. (c) What is the seed? (d) Recover the 17-character input and say how you would check it.

> [!check]- Answer & Why  
> **(a)** Accumulator. In the code, `add BYTE PTR [rbp-0x1],al` reads and updates the same slot every iteration, and that slot is stored to `buf`. In the runs, changing index 16 changed only the last byte. Changing index 6 changed byte 6 and every later one (each later byte rose by 1, because 'B' is one more than 'A').
>
> **(b)** Not a permutation: reads and writes both use $i$, and the byte that changed stayed at its own position. Not index-dependent: nothing reads $i$ except to address the arrays, and the same input byte gives different outputs depending on what came before.
>
> **(c)** In the all-`A` run, `got[0]` is `0x41`, which is `'A'`. So the seed is 0 and `out[0] = s[0]`. The next byte is `0x41 + 0x41 = 0x82`, and the byte after that is `0xc3`, then `0x04`: `0xc3 + 0x41 = 0x104`, which wraps to `0x04`. The slot is one byte, so overflow is $\bmod\ 256$ automatically.
>
> **(d)** The previous output is in the expected array, so $s_i = (w_i - w_{i-1}) \bmod 256$ with $s_0 = w_0$. Python 3.12.3:
>
> 
>
```python
import subprocess
w = bytes.fromhex("73e85582e64bb8275495d71a5ea3e93078")
s = bytes([w[0]] + [(w[i]-w[i-1]) & 255 for i in range(1,len(w))]).decode()
print(s, subprocess.run(["./sum", s], capture_output=True, text=True).stdout.strip())
```
>
> Observed output: `sum-demo-ABCDEFGH OK`. You verify by running the binary on your answer.
>
> Source, to rebuild with Setup's flags:
>
> 
>
```c
#include <stdio.h>
#include <string.h>
static const unsigned char want[17] = {0x73,0xe8,0x55,0x82,0xe6,0x4b,0xb8,0x27,0x54,0x95,0xd7,0x1a,0x5e,0xa3,0xe9,0x30,0x78};
__attribute__((noinline)) int check(const char *s){
  unsigned char buf[17]; unsigned char acc = 0;
  if (strlen(s)!=17) return 0;
  for (int i=0;i<17;i++){ acc += (unsigned char)s[i]; buf[i]=acc; }
  return memcmp(buf,want,17)==0;
}
int main(int argc,char**argv){ if(argc<2) return 2; int ok=check(argv[1]); puts(ok?"OK":"NO"); return !ok; }
```

> [!question] Transfer: `vault-door-7` (source level)  
> This retired picoCTF 2019 challenge is Java source. Its method builds each of 8 integers from 4 consecutive password bytes using left shifts by 24, 16, 8 and 0. Public copies carry different expected integers, so constants vary by instance. Take the instance in one public copy: the first two expected integers are `1096770097` and `1952395366`.  
> [git.pvv.ntnu.no +2](https://git.pvv.ntnu.no/oysteikt/hacc/src/branch/main/rev/vault_door_7/VaultDoor7.java)  
> (a) Which of the three patterns is this closest to? Which do you reject? (b) Write the inverse for one integer. (c) Decode the two integers. (d) Why does one changed input byte affect only one output integer here, and what does that do to the one-byte test?

> [!check]- Answer & Why  
> **(a)** Closest to index-dependent. The shift amount depends on the byte's position inside its group of four, $j = i \bmod 4$. There is no state carried across iterations, so not an accumulator. Bytes are not moved between groups in a data-dependent way, so not a permutation in the sense of this unit.
>
> **(b)** Byte $j$ of group $k$ is $(x_k \gg (24 - 8j)) \,\&\, \mathrm{0xFF}$ for $j = 0..3$.
>
> **(c)** `1096770097` is `0x415F6231`, which is `A`, `_`, `b`, `1`. `1952395366` is `0x745F3066`, which is `t`, `_`, `0`, `f`. So the first eight characters are `A_b1t_0f`. For the whole instance I ran the same decoding in Python 3.12.3 over all 8 integers in that public copy (observed): `A_b1t_0f_b1t_sh1fTiNg_fb12546a4d`.
>
> **(d)** Four input bytes feed one output integer, so one changed byte changes exactly one integer, though several of its bytes move. Compare in units of integers, not bytes. [Unverified] I did not compile or run the Java; this is source-level reasoning plus the Python decode.

---

### Retention Anchors

**Decision triggers.**

| Artifact signal | Pattern | Inversion | Reject because |
| --- | --- | --- | --- |
| Read formula differs from write formula (`0x17 - i`, `0x2e - i`) | Permutation | Build `src[output] = input index`, then `sol[src[i]] = target[i]` | One-byte change lands at a different position |
| A slot is read before written in the body and set before the loop | Accumulator | Front to back: `s[i] = f⁻¹(out[i], out[i-1])` | One-byte change spreads to every later output |
| `and eax,1`, or the counter slot used in arithmetic or a branch | Index-dependent | Per-byte inverse that takes $i$ | One byte, same position, and the code reads $i$ |

**Invariants.**

- A slot is state only if it is read before it is written in the body. Seeing a leftover value in the first row of a trace does not make it state.
- The accumulator inverse needs the previous output, which you already have in the expected array, never the previous input.
- A permutation table must contain each input index exactly once before you trust it.
- Overflow wraps at the width of the slot: $\bmod\ 256$ for a byte.

**Common error traps.**

- Applying one inverse to every byte when a branch on $i$ chose the forward key.
- Reading a trace row as "after." Mine show the state before the instruction runs.
- Bounds: `cmp 0x16` with `jg` means $i \le 22$ is transformed, inclusive.
- Skipping the seed and the first element.
- Copying a flag or target string from a write-up. Instances differ, so re-derive.

[Unverified] gdb equivalent of my tracer, not run here because gdb is not installed in the authoring sandbox. Take the address from your own `objdump`: `break *0x401174 if *(int*)($rbp-4) == 9`, then `run 'picoCTF{r3v3rs36ad73964}'`, then `stepi` with `info registers rax rdx` repeated, and `x/bx $rbp-5` for `c`. Check your rows against the trace table above.
