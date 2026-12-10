## Bypass vs Understanding: Patching and Hooking

> **Evidence status (read first).** The artifact is **self-built**, not a retired archived challenge. I could not fetch and run an archived binary in this build environment, so I made a small crackme and included its full source. The shape is deliberately CTF-like, and the flag in it is mine and not from any competition. Everything labelled *observed* ran on **Ubuntu 24.04.5, gcc 13.3.0, GNU objdump 2.42**. That is **not** Debian 12. `gdb` and `ltrace` were not installed there and there was no network, so **every gdb output below is `[Unverified]`**: it is derived by reasoning from the observed disassembly, and you confirm it yourself. Your addresses may differ on Debian 12, so you recompute them with the offset formula below and do not copy them.

### Advance Organizer

**Goal:** make one binary accept a wrong password three ways (an on-disk byte patch, an in-debugger patch, and a hook on `strcmp`), then say what each way gives you. The surprising result is that the flag can be *computed from the correct input*. A bypass that skips the check then leaves the flag unrecovered.

**Prerequisites (one-line refreshers):**

- *Targeted breakpoints (ch06.it01):* `break *ADDR` stops before an instruction, and `x/s $rsi` reads a string argument just before a call.
- *Compare, branch (ch03.it03):* `test eax,eax` sets ZF when `eax` is 0, and `je` jumps when ZF is set.

**When to use this procedure:** you have found the verdict branch (the instruction that separates success from failure) and need to decide between forcing it and understanding it.

**Timebox:** 60 min for a novice. **Stop and re-triage if:** the patched binary segfaults (the instruction length is wrong, so recheck ch02.it03), or the "flag" you get back is unreadable. Unreadable output means stop patching and go find the real input.

> [!question] Entry Prediction  
> `./crackme PASSWORD` prints `Access denied` for a wrong password, and `Access granted` plus a flag for the right one. You flip the verdict branch so that a wrong password is accepted, then run it with 16 letter A's. What do you expect on the `flag:` line: the real flag, nothing, or something else? Commit to an answer before opening the check.

> [!check]- Answer & Why  
> Observed: `Access granted`, then a line of unreadable bytes. The flag is not stored as text. The program computes it from your input, so the wrong input produces a wrong flag. Skipping the check removed the gate and left the lock's key as it was.

### Conceptual Why + Worked Example

**Why the three methods differ.** All three attack the same decision, "does the input equal the secret?", at a different layer:

- *On-disk patch* changes the instruction bytes in the file.
- *In-debugger patch* changes registers or memory of one running process.
- *Hook* replaces the function that supplies the answer.

None of them changes what is in `argv[1]`, and later code can still read it.

```mermaid
flowchart TD
  IN["argv[1] = input string"] --> CMP["call strcmp(input, secret)"]
  CMP --> T["test eax,eax"]
  T --> J{"je: ZF set?"}
  J -- "yes" --> G["puts Access granted"]
  J -- "no" --> D["puts Access denied"]
  G --> X["xor ecx,eax at 0x401236: blob byte ^ input byte"]
  IN -.-> X
  X --> F["printf flag: ..."]
  P1["A: patch je -> jne on disk"] -.-> J
  P2["B: set flags or rip in gdb"] -.-> J
  P3["C: LD_PRELOAD strcmp returns 0"] -.-> CMP
```

Dotted arrows from A, B and C stop at the decision. The dotted arrow from `argv[1]` into the `xor` is untouched by all three.

**The artifact** (self-built; save as `crackme.c`):

```c
#include <stdio.h>
#include <string.h>
static const unsigned char blob[16] = { 0x05, 0x03, 0x13, 0x15, 0x1e, 0x11, 0x11, 0x5b, 0x37, 0x5f, 0x19, 0x2c, 0x06, 0x59, 0x09, 0x16 };
int main(int argc, char **argv) {
    char out[17] = {0};
    if (argc < 2) { puts("usage: ./crackme PASSWORD"); return 2; }
    if (strcmp(argv[1], "correct-horse-ok") != 0) { puts("Access denied"); return 1; }
    puts("Access granted");
    for (int i = 0; i < 16 && argv[1][i]; i++) out[i] = blob[i] ^ argv[1][i];
    printf("flag: %s\n", out);
    return 0;
}
```

Treat it as a black box first. Build with `gcc -O0 -no-pie -fno-stack-protector -o crackme crackme.c`. I used `-no-pie` so addresses stay fixed and the byte arithmetic is easy to see. On a stripped PIE binary you would add the load base from `info proc mappings`.

**Step 1: baseline** (observed):

```
$ ./crackme wrong              -> Access denied      (exit 1)
$ ./crackme correct-horse-ok   -> Access granted / flag: flag{rev_0k_ctf}   (exit 0)
```

**Step 2: annotated trace, before any patch** (observed from `objdump -d -M intel` on the built binary):

| Address | Instruction | What it does, and why |
| --- | --- | --- |
| 4011bc | `mov rax,[rbp-0x30]` | Loads `argv`, which was saved from `rsi` at 401185. |
| 4011c0 | `add rax,0x8` | Pointers are 8 bytes wide, so this is `&argv[1]`. |
| 4011c4 | `mov rax,[rax]` | Loads `argv[1]`, the address of the input string. |
| 4011c7 | `lea rdx,[rip+0xe6c]` | Computes an address only: `0x40203a`, the secret in `.rodata`. |
| 4011ce / 4011d1 | `mov rsi,rdx` / `mov rdi,rax` | Argument 2 is the secret and argument 1 is the input. |
| 4011d4 | `call strcmp@plt` | Returns 0 in `eax` if the strings are equal. |
| 4011d9 | `test eax,eax` | ZF becomes 1 only when `eax` is 0. |
| 4011db | `je 4011f6` | Bytes `74 19`. The offset 0x19 is 25, and 0x4011dd + 25 = 0x4011f6, the "granted" block. **This is the verdict branch.** |

**Why this triggers the procedure:** the pattern `call strcmp; test eax,eax; je/jne` is the trigger. Alternatives I rejected: patching the `puts` strings (cosmetic) and hunting for a password first (kept for Step 7).

### Three Bypasses (all observed except B)

**File offset formula** (from `readelf -S`: `.text` is at VMA `0x401090`, file offset `0x1090`):

$$
\text{offset} = \text{VMA} - \texttt{0x401090} + \texttt{0x1090}
$$

For `0x4011db` that gives `0x11db`. The offset equals the VMA minus `0x400000` here only by coincidence. Always compute it.

**A. On-disk patch** (observed):

```
$ xxd -s 0x11db -l 2 crackme              -> 000011db: 7419
$ cp crackme crackme_p
$ printf '\x75' | dd of=crackme_p bs=1 seek=$((0x11db)) conv=notrunc
$ objdump -d -M intel --no-show-raw-insn crackme_p | grep 4011db  ->  jne 4011f6
$ ./crackme_p AAAAAAAAAAAAAAAA            -> Access granted / flag: DBRT_PP^Zv^^XmG^XHW   (via cat -v)
$ ./crackme_p correct-horse-ok            -> Access denied   (exit 1)
```

The opcode `74` (`je`) became `75` (`jne`) and the length is unchanged, which is why it does not crash. The correct password is now *rejected*, which confirms you inverted the branch.

**B. In-debugger patch** (`[Unverified]`: not run here; the logic follows from the trace). Break on the `test` so the flags exist before the branch reads them:

```
$ gdb -q ./crackme
(gdb) set disassembly-flavor intel
(gdb) break *0x4011d9
(gdb) run AAAAAAAAAAAAAAAA
(gdb) stepi
(gdb) info registers eflags    # [Inference] ZF not set (eax != 0)
(gdb) set $eflags |= 0x40      # ZF is bit 6, i.e. 0x40
(gdb) continue
```

Alternatives: `set $rip = 0x4011f6` jumps straight to the granted block, and `set {unsigned char}0x4011db = 0x75` patches the byte in the live process. `[Inference]` all three should print the same unreadable flag as A. This is a temporary change that vanishes when the process exits.

**C. Hook** (observed). A shared library whose `strcmp` always says "equal":

```c
/* shim.c */
#include <string.h>
int strcmp(const char *a, const char *b) { (void)a; (void)b; return 0; }
```

```
$ gcc -shared -fPIC -o shim.so shim.c
$ LD_PRELOAD=$PWD/shim.so ./crackme AAAAAAAAAAAAAAAA   -> Access granted / flag: DBRT_PP^Zv^^XmG^XHW
```

The dynamic loader resolves `strcmp` to your copy first. This only works because `crackme` is dynamically linked (`file` shows it).

**Step 6: why the flag is garbage.** At `0x401236` the program does `xor ecx,eax`: one operand is a byte from `blob`, the other is a byte of `argv[1]`. A, B and C all leave `argv[1]` as A's. Because XOR is its own inverse, `blob ^ 'A'` is not the flag. **Failed hypothesis:** "bypassing the check solves it." The garbage line kills it. It corrects the misconception that a bypass and a solve are the same thing.

**Step 7: recover the real input** (the understanding path, observed):

```
$ objdump -s -j .rodata crackme    -> at 0x402030..0x402040: "...PASSWORD.correct-horse-ok."
```

The `lea` at 4011c7 pointed at `0x40203a`, which is the `c` of `correct-horse-ok`. In gdb the same string appears at `break *0x4011d4` then `x/s $rsi` (`[Inference]`: `"correct-horse-ok"`). Then `./crackme correct-horse-ok` prints `flag: flag{rev_0k_ctf}`.

### Faded Example

Same binary, but now you *observe* instead of *override*. Fill in the blanks.

```c
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
int strcmp(const char *a, const char *b) {
    int (*real)(const char *, const char *) = dlsym(______, "strcmp");
    fprintf(stderr, "[spy] strcmp(\"%s\", \"%s\")\n", a, b);
    return ______;
}
```

> [!question]  
> (1) What goes in the first blank, and what in the second? (2) You run `LD_PRELOAD=$PWD/spy.so ./crackme AAAAAAAAAAAAAAAA`. What do the exit status and the `[spy]` line show? (3) Does this give you the flag directly?

> [!check]- Answer & Why  
> (1) First blank: `RTLD_NEXT`, which means "the next `strcmp` after me", the real libc one. Without it the hook would call itself forever. Second blank: `real(a, b)`, which passes the true verdict through. (2) Observed: `Access denied`, exit 1, and `[spy] strcmp("AAAAAAAAAAAAAAAA", "correct-horse-ok")` on stderr. Your hook leaked the secret at call time. (3) No. It gives you the *input* to type. You still run `./crackme correct-horse-ok` yourself to get `flag{rev_0k_ctf}` (observed). A hook can be a bypass tool or an observation tool, and the observation use is the one that recovers flags here.

### Boundary Conditions & Failure Modes

| Situation | What breaks | Next move |
| --- | --- | --- |
| Patch is the wrong length, or you used the VMA as the offset | Segfault or a corrupted neighbouring instruction | Recheck ch02.it03, recompute the offset, re-dump with `objdump` |
| Binary is statically linked | `LD_PRELOAD` has nothing to override | Use A or B, or find the inlined compare |
| Success output is a **constant** string in `.rodata` | Bypass *does* print the flag, so patching suffices | Check where the flag bytes come from before spending time |
| Flag derives from input (this unit) | Any bypass gives garbage | Recover the real input (Step 7) |
| gdb patch (B) | Lost when the process exits | Use A for a persistent file |

Also note the "timebox" line: if you are still patching after 30 min and the flag is garbage, stop and re-triage.

### Exit Check (Unassisted Problem & Transfer)

> [!question]  
> **Unassisted.** Using only `crackme`, list the minimum steps to obtain the real flag *without* any bypass. Name the artifact that tells you the password and one thing that confirms the answer.
>
> **Transfer (hypothetical, not a tool output).** A different binary also checks a password with `strcmp`, but its success block does `puts("flag{...}")` with the whole flag as one `.rodata` string. A teammate patches the `je`, gets "granted" with a wrong password, and calls it solved. Is the teammate right? What single check settles it?

> [!check]- Answer & Why  
> **Unassisted:** (1) find the verdict branch with `objdump`, (2) read the `lea` target at the `strcmp` call (`0x40203a`), (3) dump it with `objdump -s -j .rodata` or `x/s $rsi` at the call, (4) run `./crackme correct-horse-ok`. Confirmation: exit status 0 and a readable `flag{...}` line.
>
> **Transfer:** Yes, in that case. The flag is a constant that the program prints regardless of input, so bypassing the gate reveals it. The check is: where do the flag bytes come from? If `strings` or the **Defined Strings** window shows the full flag text, the output is input-independent. If the printed bytes pass through an `xor` or other mixing with the input buffer, as in this unit, the bypass is not enough.

### Retention Anchors

- **Decision trigger:** `call strcmp` → `test eax,eax` → `je/jne` is the verdict branch. Before patching, ask "does later code use my input?"
- **Invariant:** a bypass changes *control flow* (which block runs). It never changes *data* (what `argv[1]` holds).
- **Offset trap:** file offset = VMA − section VMA + section file offset. Verify with `xxd` before and `objdump` after.
- **Error trap:** garbage flag after a bypass means the flag depends on the input. Go find the input.
- **Persistence:** on-disk patches persist, gdb patches do not, and hooks last only while `LD_PRELOAD` is set.

Next: ch06.it03 (scripted debugging and the instruction-count oracle).
