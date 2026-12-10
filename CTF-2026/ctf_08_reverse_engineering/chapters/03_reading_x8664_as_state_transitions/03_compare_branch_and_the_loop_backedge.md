## Compare, Branch and the Loop Back-Edge

### Advance Organizer

**Goal.** Given a loop in disassembly, label its **counter**, **pointer** (if any), **exit condition** and **failure exit** (if any), then rewrite it in Python from your annotation alone.

**Refresher (ch03.it02).** Instructions such as `add`, `sub` and `xor` change a register and, as a side effect, set one-bit **flags** (ZF = result was zero, SF = top bit of result, CF = unsigned carry or borrow).

**Use this procedure when** you see a jump whose target address is **lower** than the jump's own address. That backward jump is called a **back-edge**, and it usually means a loop.

**Timebox: 75 minutes.**

| Block | Minutes |
| --- | --- |
| Entry prediction | 5 |
| Worked example: `asm2` | 25 |
| Worked example: compare-loop drill | 15 |
| Faded example | 10 |
| Exit check | 20 |

**Stop and re-triage if** you cannot state a loop's exit condition after 20 minutes. Go to [the watch-the-jump procedure](#boundary-conditions--failure-modes).

**Artifact scope**

- **Real artifact:** picoCTF 2019 `asm2` (Reverse Engineering, past competition), variant `asm2(0x9,0x1e)`. It is 32-bit x86. The compare and jump reading used here carries over to x86-64.
- **What it lacks:** `asm2` is a counting loop. It has no pointer and no failure exit.
- **Drill specimens:** to cover those two, this unit uses two small x86-64 programs **written for this manual**. They are not CTF artifacts and contain no flags.

**Lab environment.** All output shown was observed on **Ubuntu 24.04.5 x86-64** with binutils 2.42 (`as`, `ld`, `objdump`), gdb 15.1 and Python 3.13.18. It was **not** re-run on Debian 12 or Kali. To work in Debian, this container line should serve [Unverified: not run, no output captured]:

```bash
# Host: x86-64 Linux with Docker. Image: debian:bookworm
docker run --rm -it --cap-add=SYS_PTRACE --security-opt seccomp=unconfined \
  -v "$PWD":/work -w /work debian:bookworm bash
# then, inside: apt-get update && apt-get install -y binutils gdb python3
```

All tools are free.

---

> [!question] Entry Prediction  
> A program runs these two instructions. `DWORD PTR [ebp-0x8]` means "the 4 bytes in memory at address `ebp-8`".
>
> 
>
```
cmp DWORD PTR [ebp-0x8],0x47a6
jle <earlier address>          ; jump if less than or equal
```
>
> The cell holds `9`. You pause **after** `cmp` but **before** `jle`, and overwrite the cell with `999999`. Does `jle` still jump?

> [!check]- Answer & Why  
> **Yes, it still jumps.** `jle` never looks at the cell or at the previous line's values. It reads only the flags register. `cmp` already recorded the result of "9 versus 0x47a6" there, and writing to memory from the debugger does not change those flags. Step 4 below shows the observed proof.

---

### Conceptual Why + Worked Example

#### Three ideas

**1. Flag-to-branch pair.** A decision takes two instructions.

- `cmp a, b` computes `a − b`, sets flags, and **throws the result away**.
- `test a, b` does the same with `a AND b`. So `test al, al` sets ZF=1 exactly when `al` is 0.
- A **conditional jump** (`jz`, `jnz`, `jl`, `jg` and relatives) then reads the flags. If its condition holds, execution goes to the target (the jump is **taken**). Otherwise it continues to the next line.

`jz` and `je` are the same instruction, as are `jnz` and `jne`. `objdump` prints `je` and `jne`.

**2. A loop is a backward jump** with something that changes on each pass (a counter) and a condition that eventually stops the jump being taken.

**3. Signed and unsigned jump families.** The same 32 bits can be read two ways (ch00.it03), and `cmp` does not know which you meant. The **jump** chooses.

- Signed ("less / greater": `jl`, `jle`, `jg`) uses SF and **OF**. OF, the overflow flag, is new here: it is 1 when the true signed result did not fit in the register width. `jl` is taken when SF≠OF. `jle` is taken when SF≠OF **or** ZF=1.
- Unsigned ("below / above": `jb`, `jbe`, `ja`) uses CF. `jb` is taken when CF=1. `jbe` is taken when CF=1 **or** ZF=1.

#### Decision: how to attack `asm2`

**Trigger:** the question asks what a routine returns, and the listing has a back-edge.

| Option | Verdict | Why |
| --- | --- | --- |
| Hand-simulate every pass | Rejected | Over a hundred passes, easy to slip |
| Only run it and read the result | Rejected as the first move | Gives a number but no reimplementation |
| Annotate, trace two passes, generalise, then run to confirm | **Chosen** | Cheap, and the run checks your reading |

#### Step 0: build it

The instructions come from an [archived write-up of the challenge](https://picoctf2019.haydenhousen.com/reverse-engineering/asm2) (it contains the answer, so open it later). I rewrote the jump targets as labels. Reassembled, the instruction offsets `<+0>` to `<+44>` match the archived listing.

`launch.S` is a **sealed launcher**. It hands two numbers to `asm2` and turns the return value into the exit status. Do not study it yet.

```bash
# Base: Ubuntu 24.04.5 (see environment note) · binutils 2.42
mkdir -p ~/ctf08 && cd ~/ctf08
cat > asm2.S <<'EOF'
.intel_syntax noprefix
.globl asm2
asm2:
    push ebp
    mov  ebp, esp
    sub  esp, 0x10
    mov  eax, DWORD PTR [ebp+0xc]
    mov  DWORD PTR [ebp-0x4], eax
    mov  eax, DWORD PTR [ebp+0x8]
    mov  DWORD PTR [ebp-0x8], eax
    jmp  .Lcheck
.Lbody:
    add  DWORD PTR [ebp-0x4], 0x1
    add  DWORD PTR [ebp-0x8], 0xa9
.Lcheck:
    cmp  DWORD PTR [ebp-0x8], 0x47a6
    jle  .Lbody
    mov  eax, DWORD PTR [ebp-0x4]
    leave
    ret
EOF
cat > launch.S <<'EOF'
.intel_syntax noprefix
.globl _start
_start:
    push SECOND
    push FIRST
    call asm2
    mov  ebx, eax
    mov  eax, 1
    int  0x80
EOF
build() {   # usage: build FIRST SECOND SOURCE OUTPUT
  as --32 --defsym FIRST=$1 --defsym SECOND=$2 launch.S -o launch.o &&
  as --32 "$3" -o body.o &&
  ld -m elf_i386 launch.o body.o -o "$4"
}
build 0x9 0x1e asm2.S asm2
objdump -d -M intel --no-show-raw-insn asm2 | sed -n '/<asm2>:/,$p'
```

Observed output:

```
08049012 <asm2>:
 8049012:	push   ebp
 8049013:	mov    ebp,esp
 8049015:	sub    esp,0x10
 8049018:	mov    eax,DWORD PTR [ebp+0xc]
 804901b:	mov    DWORD PTR [ebp-0x4],eax
 804901e:	mov    eax,DWORD PTR [ebp+0x8]
 8049021:	mov    DWORD PTR [ebp-0x8],eax
 8049024:	jmp    8049031 <asm2+0x1f>
 8049026:	add    DWORD PTR [ebp-0x4],0x1
 804902a:	add    DWORD PTR [ebp-0x8],0xa9
 8049031:	cmp    DWORD PTR [ebp-0x8],0x47a6
 8049038:	jle    8049026 <asm2+0x14>
 804903a:	mov    eax,DWORD PTR [ebp-0x4]
 804903d:	leave
 804903e:	ret
```

#### Step 1: annotate every line

`ebp` is a 32-bit register that stays fixed while this routine works, so `[ebp±n]` names fixed memory cells. Take as given that `[ebp+0x8]` holds the first argument (`0x9`) and `[ebp+0xc]` the second (`0x1e`). Chapter 4 derives this.

Call `[ebp-0x8]` **gate** (it is compared) and `[ebp-0x4]` **tally** (it is returned).

| Address | Instruction | What it does, and why you care |
| --- | --- | --- |
| `…012`–`…015` | `push` / `mov` / `sub` | Setup boilerplate. Skip until Chapter 4 |
| `…018`–`…01b` | `mov`, `mov` | tally = second argument (30) |
| `…01e`–`…021` | `mov`, `mov` | gate = first argument (9) |
| `…024` | `jmp …031` | Unconditional: go to the **check first**, so the body can run zero times |
| `…026` | `add [ebp-4],1` | Body: tally += 1 (the **counter**) |
| `…02a` | `add [ebp-8],0xa9` | Body: gate += 169 (drives the exit) |
| `…031` | `cmp [ebp-8],0x47a6` | Flags from gate − 18342 |
| `…038` | `jle …026` | **Back-edge.** Stay while gate ≤ 18342, signed |
| `…03a` | `mov eax,[ebp-4]` | Return value = tally |
| `…03d`–`…03e` | `leave`, `ret` | Exit boilerplate. Chapter 4 |

**Exit condition:** the loop ends when `jle` is *not* taken, meaning gate > 18342. There is no pointer and no failure exit.

```mermaid
flowchart TD
    A["gate = 9, tally = 30"] --> C{"cmp gate, 0x47a6<br/>jle taken?"}
    C -- "yes: gate <= 18342 (back-edge)" --> B["tally += 1<br/>gate += 0xa9"]
    B --> C
    C -- "no: gate > 18342" --> D["return tally"]
```

Spiral check (ch00.it03): run `objdump` without `--no-show-raw-insn` and the `cmp` bytes read `81 7d f8 a6 47 00 00`. The last four are `0x000047a6` stored little-endian.

#### Step 2: trace the first two checks

`x/2dw $ebp-8` shows two signed 4-byte values: gate, then tally.

```bash
# Base: Ubuntu 24.04.5 · gdb 15.1
gdb -q -batch -ex 'set disassembly-flavor intel' -ex 'break *asm2+38' -ex run \
  -ex 'x/2dw $ebp-8' -ex 'info registers eflags' -ex stepi -ex 'x/i $pc' \
  -ex continue -ex 'x/2dw $ebp-8' -ex 'info registers eflags' ./asm2
```

Observed output (the address `0xffff8cf8` may differ for you):

```
Breakpoint 1 at 0x8049038

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8cf8:	9	30
eflags         0x287               [ CF PF SF IF ]
0x08049026 in asm2 ()
=> 0x8049026 <asm2+20>:	add    DWORD PTR [ebp-0x4],0x1

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8cf8:	178	31
eflags         0x297               [ CF PF AF SF IF ]
```

Read the first check: SF is listed (1) and OF is not (0). SF≠OF, so "less", so `jle` is taken. After `stepi` we are back at the body. Ignore PF, AF and IF here.

#### Step 3: generalise, then watch the exit

Gate starts at 9 and grows by 169. With start $g_0$, step $s$ and limit $L$ (when $g_0 \le L$ and nothing overflows), the number of body passes is:

$$
n=\left\lfloor \frac{L-g_0}{s}\right\rfloor+1=\left\lfloor \frac{18342-9}{169}\right\rfloor+1=109
$$

So tally should end at 30 + 109 = 139 = `0x8b`. Now check the last two comparisons. `ignore 1 107` tells gdb to pass breakpoint 1 silently 107 times.

```bash
# Base: Ubuntu 24.04.5 · gdb 15.1
gdb -q -batch -ex 'set disassembly-flavor intel' -ex 'break *asm2+38' -ex run \
  -ex 'ignore 1 107' -ex continue -ex 'x/2dw $ebp-8' -ex 'info registers eflags' \
  -ex continue -ex 'x/2dw $ebp-8' -ex 'info registers eflags' \
  -ex stepi -ex 'x/i $pc' ./asm2
```

Observed output:

```
Breakpoint 1 at 0x8049038

Breakpoint 1, 0x08049038 in asm2 ()

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8cf8:	18261	138
eflags         0x297               [ CF PF AF SF IF ]

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8cf8:	18430	139
eflags         0x202               [ IF ]
0x0804903a in asm2 ()
=> 0x804903a <asm2+40>:	mov    eax,DWORD PTR [ebp-0x4]
```

| Check # | gate | tally | ZF / SF / OF | `jle` |
| --- | --- | --- | --- | --- |
| 1 | 9 | 30 | 0 / 1 / 0 | taken |
| 2 | 178 | 31 | 0 / 1 / 0 | taken |
| 109 | 18261 | 138 | 0 / 1 / 0 | taken |
| 110 | 18430 | 139 | 0 / 0 / 0 | **falls through** |

The compare runs 110 times and the body 109 times. `./asm2; echo $?` printed `139`, which agrees with the archived answer `0x8b`.

#### Step 4: prove the jump reads flags, not the cell

```bash
# Base: Ubuntu 24.04.5 · gdb 15.1
# set {int}(ADDR) = V   writes a 4-byte value into the running program
gdb -q -batch -ex 'set disassembly-flavor intel' -ex 'break *asm2+38' -ex run \
  -ex 'set {int}($ebp-8) = 999999' -ex 'x/dw $ebp-8' \
  -ex 'info registers eflags' -ex stepi -ex 'x/i $pc' ./asm2
```

Observed output:

```
Breakpoint 1 at 0x8049038

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8cf8:	999999
eflags         0x287               [ CF PF SF IF ]
0x08049026 in asm2 ()
=> 0x8049026 <asm2+20>:	add    DWORD PTR [ebp-0x4],0x1
```

The cell says 999999, yet the jump went back to the body. **The flags decided.**

#### Failed path: "`jle` compares unsigned numbers"

**Wrong hypothesis:** feed first argument `0xfffffff0`. It is a huge number, larger than `0x47a6`, so the loop is skipped and the result is the untouched second argument, 30.

**Test it.** Also build a copy patched to use the unsigned jump `jbe` as a control.

```bash
# Base: Ubuntu 24.04.5 · binutils 2.42 · gdb 15.1
build 0xfffffff0 0x1e asm2.S asm2neg
sed 's/jle /jbe /' asm2.S > asm2u.S
build 0xfffffff0 0x1e asm2u.S asm2neg_jbe
./asm2neg; echo $?; ./asm2neg_jbe; echo $?
for b in asm2neg asm2neg_jbe; do echo "-- $b"
  gdb -q -batch -ex 'set disassembly-flavor intel' -ex 'break *asm2+38' -ex run \
    -ex 'x/dw $ebp-8' -ex 'x/uw $ebp-8' -ex 'info registers eflags' \
    -ex stepi -ex 'x/i $pc' ./$b
done
```

Observed output:

```
139
30
-- asm2neg
Breakpoint 1 at 0x8049038

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8ce8:	-16
0xffff8ce8:	4294967280
eflags         0x292               [ AF SF IF ]
0x08049026 in asm2 ()
=> 0x8049026 <asm2+20>:	add    DWORD PTR [ebp-0x4],0x1
-- asm2neg_jbe
Breakpoint 1 at 0x8049038

Breakpoint 1, 0x08049038 in asm2 ()
0xffff8ce8:	-16
0xffff8ce8:	4294967280
eflags         0x292               [ AF SF IF ]
0x0804903a in asm2 ()
=> 0x804903a <asm2+40>:	mov    eax,DWORD PTR [ebp-0x4]
```

**Evidence that kills it:** the real instruction returns 139, not 30. Both builds have **identical flags** (SF=1, CF=0, ZF=0, OF=0) and go opposite ways.

- `jle` sees SF≠OF: −16 is less than 18342, so it loops.
- `jbe` sees CF=0 and ZF=0: 4294967280 is above 18342, so it leaves.

**Corrected rule:** read the jump mnemonic to learn the signedness. Never infer it from how the number looks in a hex dump.

#### Step 5: reimplement

Python integers never wrap, so you must mask to 32 bits and convert to signed yourself.

```bash
# Base: Ubuntu 24.04.5 · Python 3.13.18
cat > re_asm2.py <<'EOF'
def s32(x):                      # read a 32-bit pattern as signed
    x &= 0xffffffff
    return x - 0x100000000 if x & 0x80000000 else x

def asm2(first, second):
    gate, tally = first & 0xffffffff, second & 0xffffffff
    while s32(gate) <= 0x47a6:   # jle: SIGNED, "stay while <="
        tally = (tally + 1) & 0xffffffff
        gate = (gate + 0xa9) & 0xffffffff
    return tally

print(hex(asm2(0x9, 0x1e)), hex(asm2(0xfffffff0, 0x1e)))
EOF
python3 re_asm2.py
```

Observed output: `0x8b 0x8b`. Both match the binaries (139). The two inputs happen to need the same number of passes.

---

#### Worked example 2: a byte-by-byte compare loop (drill specimen A)

**Trigger:** a back-edge, a byte load through `[base + index]`, and a conditional jump that leaves the loop early.

**Alternatives rejected:** `strings` shows stored bytes (`655*`), not what input produces them. `ltrace` sees library calls, and this program makes none. So read the loop.

```bash
# Base: Ubuntu 24.04.5 · binutils 2.42
cat > drill_a.S <<'EOF'
.intel_syntax noprefix
.globl _start
.section .rodata
table:  .byte 0x36,0x35,0x35,0x2a
.text
_start:
    mov  esi, OFFSET candidate
    mov  edi, OFFSET table
    xor  ecx, ecx
.L1:
    mov  al, BYTE PTR [rsi+rcx]
    xor  al, 0x5a
    cmp  al, BYTE PTR [rdi+rcx]
    jne  .L2
    add  ecx, 1
    cmp  ecx, 4
    jl   .L1
    mov  al, BYTE PTR [rsi+rcx]
    test al, al
    jnz  .L2
    xor  edi, edi
    jmp  .L3
.L2:
    mov  edi, 1
.L3:
    mov  eax, 60
    syscall
EOF
mk() {   # usage: mk SPECIMEN CANDIDATE
  printf '.section .data\n.globl candidate\ncandidate: .asciz "%s"\n' "$2" > cand.S
  as cand.S -o cand.o && as "$1.S" -o "$1.o" && ld "$1.o" cand.o -o "$1"
}
mk drill_a loop
objdump -d -M intel --no-show-raw-insn drill_a | sed -n '/<_start>:/,$p'
objdump -s -j .rodata drill_a | tail -1
```

The candidate input is baked into `.data` as a NUL-terminated string. Observed output:

```
0000000000401000 <_start>:
  401000:	mov    esi,0x403004
  401005:	mov    edi,0x402000
  40100a:	xor    ecx,ecx
  40100c:	mov    al,BYTE PTR [rsi+rcx*1]
  40100f:	xor    al,0x5a
  401011:	cmp    al,BYTE PTR [rdi+rcx*1]
  401014:	jne    401029 <_start+0x29>
  401016:	add    ecx,0x1
  401019:	cmp    ecx,0x4
  40101c:	jl     40100c <_start+0xc>
  40101e:	mov    al,BYTE PTR [rsi+rcx*1]
  401021:	test   al,al
  401023:	jne    401029 <_start+0x29>
  401025:	xor    edi,edi
  401027:	jmp    40102e <_start+0x2e>
  401029:	mov    edi,0x1
  40102e:	mov    eax,0x3c
  401033:	syscall
 402000 3635352a                             655*
```

**Line-by-line annotation**

| Address | Label | Why |
| --- | --- | --- |
| `401000` | input **pointer** `rsi` | Writing `esi` also clears the top half of `rsi` |
| `401005` | table pointer `rdi` | `0x402000` is the `.rodata` dump address |
| `40100a` | **counter** `ecx = 0` | Zeroing idiom |
| `40100c` | `al = input[i]` | Index is `rcx`, scale 1: one byte per step |
| `40100f` | `al ^= 0x5a` | Per-byte transform |
| `401011` | flags from `al − table[i]` | ZF=1 means equal |
| `401014` | **failure exit** | Leaves on the first mismatch |
| `401016` | `i += 1` | Sets flags, but the next `cmp` overwrites them |
| `401019`–`40101c` | **exit condition** | Back-edge: stay while `i < 4` |
| `40101e`–`401023` | length check | `test`/`jnz`: byte 4 must be NUL, else fail |
| `401025`–`401027` | success | Status 0, and jump **over** the failure line |
| `401029` | failure | Status 1 |
| `40102e`–`401033` | exit boilerplate | `edi` becomes the exit status |

```mermaid
flowchart TD
    S["i = 0"] --> L{"input[i] ^ 0x5a == table[i] ?"}
    L -- "no (jne)" --> F["status 1"]
    L -- "yes" --> I["i += 1"]
    I --> C{"i < 4 ? (jl)"}
    C -- "yes: back-edge" --> L
    C -- "no" --> N{"input[4] == 0 ? (test)"}
    N -- "no (jnz)" --> F
    N -- "yes" --> OK["status 0"]
```

**Observe the failure exit.** In gdb, `commands … end` runs a script at each hit, `silent` hides the banner, and `continue` resumes. ZF is bit 6 of `eflags`.

```bash
# Base: Ubuntu 24.04.5 · gdb 15.1
cat > a.gdb <<'EOF'
break *0x401014
commands
  silent
  printf "rcx=%d al=0x%02x table=0x%02x ZF=%d\n", $rcx, $al & 0xff, *(unsigned char*)($rdi+$rcx), ($eflags>>6)&1
  continue
end
run
EOF
mk drill_a lOop; gdb -q -batch -x a.gdb ./drill_a
mk drill_a loop; gdb -q -batch -x a.gdb ./drill_a
```

Observed output:

```
Breakpoint 1 at 0x401014
rcx=0 al=0x36 table=0x36 ZF=1
rcx=1 al=0x15 table=0x35 ZF=0
[Inferior 1 (process 750) exited with code 01]
Breakpoint 1 at 0x401014
rcx=0 al=0x36 table=0x36 ZF=1
rcx=1 al=0x35 table=0x35 ZF=1
rcx=2 al=0x35 table=0x35 ZF=1
rcx=3 al=0x2a table=0x2a ZF=1
[Inferior 1 (process 760) exited normally]
```

**Derive the code from the annotation.** XOR is its own inverse, so the accepted input is `table[i] ^ 0x5a`.

```bash
# Base: Ubuntu 24.04.5 · Python 3.13.18
cat > check_a.py <<'EOF'
table = bytes.fromhex("3635352a")

def check(s):                          # s: bytes, no NUL inside
    if len(s) < 4:
        return False
    for i in range(4):                 # counter: ecx
        if s[i] ^ 0x5a != table[i]:    # cmp + jne -> failure exit
            return False
    return len(s) == 4                 # test al,al + jnz

print(bytes(t ^ 0x5a for t in table))
print(check(b"loop"), check(b"loops"), check(b"loo"))
EOF
python3 check_a.py
```

Observed output:

```
b'loop'
True False False
```

**Stop and re-triage if** your Python and the binary disagree on any input. Run the `commands` trace on that input and find the first row that differs from your model.

---

### Faded Example

This is another `asm2` variant, with arguments `(0xb, 0x2e)`. Build it, but **do not run it yet**.

```bash
# Base: Ubuntu 24.04.5 · binutils 2.42
sed 's/0xa9/0x80/; s/0x47a6/0x63f3/' asm2.S > faded.S
build 0xb 0x2e faded.S faded
objdump -d -M intel --no-show-raw-insn faded | sed -n '/<asm2>:/,$p'
```

The part of the output that matters:

```
 8049026:	add    DWORD PTR [ebp-0x4],0x1
 804902a:	add    DWORD PTR [ebp-0x8],0x80
 8049031:	cmp    DWORD PTR [ebp-0x8],0x63f3
 8049038:	jle    8049026 <asm2+0x14>
```

> [!question] Fill the blanks, then run `./faded; echo $?`
>
> 1. gate starts at ____ and tally starts at ____.
> 2. The back-edge is at address ____.
> 3. The loop **exits** when gate ____ ____ (signed / unsigned: ____).
> 4. At the first check: SF = ____, OF = ____, so the jump is ____.
> 5. Body passes = ____. Return value = ____.

> [!check]- Answer & Why
>
> 1. gate = `0xb` (11, first argument), tally = `0x2e` (46, second argument). The load order is the same as before.
> 2. `0x8049038`. Its target `0x8049026` is lower.
> 3. Exits when gate **>** `0x63f3` (25587), **signed**, because the jump is `jle` and the exit is its opposite.
> 4. SF = 1, OF = 0 (11 − 25587 is negative and fits), so **taken**.
> 5. ⌊(25587 − 11) / 128⌋ + 1 = **200** passes. Return 46 + 200 = **246 = `0xf6`**. The rebuilt binary exits with `246`.
>
> Variant constants and arguments: [archived write-up](https://dev.to/rooyca/picoctf-writeup-reverse-engineering-asm2-1659). The value 246 comes from the formula and the rebuilt binary.

---

### Boundary Conditions & Failure Modes

| Situation | What breaks | What to do |
| --- | --- | --- |
| Back-edge is an unconditional `jmp` | The exit is not at the bottom | Find the conditional jump **inside** the loop that leaves it |
| No `cmp` just before the jump | "Find the compare" fails | Walk up to the last instruction that **writes flags** (`sub`, `add`, `and`, `xor`, `test`). `mov` does not |
| Exit depends on data (`test al,al` then `jz`) | Pass count is unknown from the code | State the count in terms of the input, such as "until NUL" |
| Counter can wrap | The closed formula is wrong | Simulate with masking. `jle` against `0x7fffffff` never exits |
| Exit is `jne` and the step skips the limit | Loop runs on until the value wraps round to the limit, if it ever does | Check that (limit − start) is divisible by the step |
| Several early exits | One "failure exit" is not enough | Label every jump that leaves the loop |
| Result above 255 read from `$?` | Exit status keeps only the low 8 bits | Read the register or memory in gdb |

#### Re-triage: set a breakpoint on the jump and watch the flags

Use this at the 20-minute mark. Break on the back-edge, print the changing values and flags at each hit, and find the row where the flags flip.

```bash
# Base: Ubuntu 24.04.5 · gdb 15.1
cat > watch.gdb <<'EOF'
break *asm2+38
commands
  silent
  printf "gate=%d tally=%d ZF=%d SF=%d OF=%d\n", *(int*)($ebp-8), *(int*)($ebp-4), ($eflags>>6)&1, ($eflags>>7)&1, ($eflags>>11)&1
  continue
end
run
EOF
gdb -q -batch -x watch.gdb ./asm2 > w.txt; head -4 w.txt; echo ...; tail -3 w.txt
```

Observed output:

```
Breakpoint 1 at 0x8049038
gate=9 tally=30 ZF=0 SF=1 OF=0
gate=178 tally=31 ZF=0 SF=1 OF=0
gate=347 tally=32 ZF=0 SF=1 OF=0
...
gate=18261 tally=138 ZF=0 SF=1 OF=0
gate=18430 tally=139 ZF=0 SF=0 OF=0
[Inferior 1 (process 737) exited with code 0213]
```

gdb prints exit codes in **octal**: `0213` is 139.

---

### Exit Check (Unassisted Problem & Transfer)

No peeking at earlier tables. Allow 20 minutes.

> [!question] Part 1: unassisted  
> Build `asm2(0xc,0x15)` with the commands below. Before running it: annotate the loop, give the return value in hex, and predict what `echo $?` will print.
>
> 
>
```bash
# Base: Ubuntu 24.04.5 · binutils 2.42
sed 's/0xa9/0xaf/; s/0x47a6/0xa3d3/' asm2.S > exit1.S
build 0xc 0x15 exit1.S exit1
objdump -d -M intel --no-show-raw-insn exit1 | sed -n '/<asm2>:/,$p'
```

> [!check]- Answer & Why
>
> - gate = 12, step = 175 (`0xaf`), limit = 41939 (`0xa3d3`), tally = 21.
> - Back-edge `jle`: stay while gate ≤ 41939, signed.
> - Passes: ⌊(41939 − 12) / 175⌋ + 1 = 240.
> - Return: 21 + 240 = 261 = **`0x105`**.
> - `./exit1; echo $?` prints **`5`**, because 261 mod 256 = 5. If you answered 5 as the return value, you read the exit channel and not the value.
>
> Source for the variant and its answer: [archived write-up](https://github.com/Dvd848/CTFs/blob/master/2019_picoCTF/asm2.md).

> [!question] Part 2: transfer (drill specimen B, new loop shape)  
> Build it, then work from the disassembly.
>
> 
>
```bash
# Base: Ubuntu 24.04.5 · binutils 2.42
cat > drill_b.S <<'EOF'
.intel_syntax noprefix
.globl _start
.section .rodata
table:  .byte 0x70,0x7b,0x53,0x5a,0x56
.text
_start:
    mov  esi, OFFSET candidate
    mov  edi, OFFSET table
    mov  ecx, 5
    mov  bl, 0x13
.L1:
    mov  al, BYTE PTR [rsi]
    xor  al, bl
    cmp  al, BYTE PTR [rdi]
    jne  .L2
    add  bl, 7
    add  rsi, 1
    add  rdi, 1
    sub  ecx, 1
    jnz  .L1
    xor  edi, edi
    jmp  .L3
.L2:
    mov  edi, 1
.L3:
    mov  eax, 60
    syscall
EOF
mk drill_b AAAAA
objdump -d -M intel --no-show-raw-insn drill_b | sed -n '/<_start>:/,$p'
```
>
> Observed output:
>
> 
>
```
0000000000401000 <_start>:
  401000:	mov    esi,0x403005
  401005:	mov    edi,0x402000
  40100a:	mov    ecx,0x5
  40100f:	mov    bl,0x13
  401011:	mov    al,BYTE PTR [rsi]
  401013:	xor    al,bl
  401015:	cmp    al,BYTE PTR [rdi]
  401017:	jne    40102d <_start+0x2d>
  401019:	add    bl,0x7
  40101c:	add    rsi,0x1
  401020:	add    rdi,0x1
  401024:	sub    ecx,0x1
  401027:	jne    401011 <_start+0x11>
  401029:	xor    edi,edi
  40102b:	jmp    401032 <_start+0x32>
  40102d:	mov    edi,0x1
  401032:	mov    eax,0x3c
  401037:	syscall
```
>
> 1. Label the counter, pointers, exit condition and failure exit.
> 2. Which instruction sets the flags that the jump at `401027` reads?
> 3. Write Python that recovers an accepted input. Test it with `mk drill_b <input>; ./drill_b; echo $?`.
> 4. Is that the **only** accepted input?
> 5. Suppose `cmp al,0x20` and `jl <failure>` were added right after the load at `401011`. Which byte values would be rejected that `jb` would let through?

> [!check]- Answer & Why
>
> 1. **Counter:** `ecx`, counting **down** from 5. **Pointers:** `rsi` (input) and `rdi` (table), both advanced each pass. **Changing key:** `bl`, starting at `0x13`, +7 per pass. **Exit:** `ecx` reaches 0. **Failure exit:** `401017`.
> 2. `sub ecx,0x1` at `401024`. No `cmp` is needed: `sub` sets ZF itself. The earlier `cmp` flags are long overwritten.
> 3. Invert each byte with the same key sequence:
>
>    
>
   ```python
   t = bytes.fromhex("707b535a56")
   print(bytes(b ^ ((0x13 + 7*i) & 0xff) for i, b in enumerate(t)))
   # b'carry'
   ```
>
>    On the binary, `carry` gives status `0` and `carrz` gives `1`.
> 4. **No.** `carryXYZ` also gives `0`. Unlike drill A, there is no `test al,al` after the loop, so any input **starting with** `carry` passes. Copying drill A's length check into your model would be wrong.
> 5. Bytes **`0x80`–`0xff`**. As signed 8-bit values they are negative, hence "less than 32", so `jl` rejects them. As unsigned values they are 128–255, not below 32, so `jb` lets them continue. Both reject `0x00`–`0x1f`.

**Pass standard:** correct labels, a working reimplementation and the prefix weakness, all without running gdb first. If you missed question 2 or 5, redo Step 4 or the failed path.

---

### Retention Anchors

**Decision triggers**

- Jump target lower than the jump's address → suspect a loop. Find what changes and what stops it.
- `[base+index]` byte load plus an early jump out → compare loop. Label counter, pointer, exit, failure.
- `l` / `g` jumps → signed. `b` / `a` jumps → unsigned.

**Invariants**

- A conditional jump reads **flags only**.
- The flags come from the **last instruction that wrote them**.
- Exit condition of a bottom-tested loop = the **opposite** of the back-edge's condition.
- Body count and compare count can differ (109 and 110 in `asm2`).

**Error traps**

| Trap | Catch it by |
| --- | --- |
| Reading `jl`/`jle` as unsigned | Testing a value with the top bit set |
| Assuming the jump re-reads the compared values | Remembering the 999999 experiment |
| Missing the check after the loop (or inventing one) | Trying a longer input |
| Taking `$?` as the full return value | Remembering it is mod 256 |
| Forgetting wraparound in Python | Masking with `0xff` or `0xffffffff` |

**Next (ch04.it01):** the setup and exit lines you skipped, and the sealed launcher, get opened by watching `push`, `pop`, `call` and `ret` live.

**Sources:** [picoCTF 2019 asm2, HHousen write-up](https://picoctf2019.haydenhousen.com/reverse-engineering/asm2). The two variant sources are linked inside their answer blocks.
