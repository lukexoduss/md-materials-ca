## Chapter 2 Synthesis: The Debugger as Microscope: Operating the Machine

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  A["Triage: file / break main"] -->|"names present"| B["break main"]
  A -->|"not defined = stripped"| C["readelf -h entry, then break *ADDR"]
  B --> D["run: a real process, frozen (ps state t)"]
  C --> D
  D --> E["Inspect only while frozen"]
  E --> F["rip = address of the NEXT instruction"]
  F --> G["bytes + known start = decode = length"]
  G --> H["next rip = rip + length (length varies, 1 to 15)"]
  H --> I["stepi / nexti / finish / continue choose how far to advance"]
  I --> E
  E --> J["x/NFU addr reads N x size bytes"]
  J --> K["little-endian: word view is byte-reversed vs byte view"]
  J --> L["Type EXEC: link-time addresses are runtime addresses"]
  J --> M["Type DYN (PIE): readelf address + load base"]
  M --> N["ASLR on: base moves in whole pages, low 12 bits fixed"]
  N --> O["gdb defaults ASLR off: matches setarch -R, not a normal run"]
  G --> P["wrong start = wrong decode: re-disassemble from symbol, entry or section start"]
```

The chain to remember is **freeze, then inspect, then decode, then advance**. A breakpoint gives you a frozen process. `rip` and `x/` tell you what is there. Decoding turns bytes into an instruction and a length. The stepping command you pick sets where `rip` goes next. Each link breaks in a recognizable way:

- **Triage:** no breakpoint set before `run`.
- **Stepping:** `next` used on a stripped binary.
- **Memory:** byte and word views confused.
- **Addresses:** a link-time address used as a runtime address.
- **Decoding:** a decode started at the wrong address.

### Side-by-Side Discrimination Table

| Choice | Use A when | Use B when | Failure mode if confused |
| --- | --- | --- | --- |
| `break main` vs `break *ADDR` | **A:** source with `-g`, or `file` says "not stripped" and names exist. | **B:** `break main` says "not defined" (stripped). Take the address from `readelf -h` Entry point. | Using A on a stripped binary gives "not defined", and the program then runs to the end if you `run` anyway. |
| `stepi` vs `next` / `step` | **A:** no line information (stripped), or you want one instruction at a time. It needs only an address. | **B:** line info exists and you want one source line (a line is several instructions). | Using `next` on a stripped binary gives an error, and the wrong conclusion is "gdb is broken." |
| `stepi` vs `nexti` | **A:** you want to enter a called function. | **B:** you want to skip a call and stay in the caller. | Using `stepi` on a `call` drops you inside the callee. Using `nexti` skips the code you wanted to see. |
| `nexti` vs `finish` | **A:** you are still at the `call` in the caller. | **B:** you are already inside the function and want to leave it (look for `Value returned` when type info exists). | The two land at the same address, so the failure is using the wrong one from the wrong place. `finish` in `main`'s caller context won't do what you expect. |
| `finish` vs `continue` | **A:** you want to return to the caller of this function. | **B:** you want to run to the next breakpoint or to the program's end. | `continue` with no later breakpoint runs the program to its end, so you lose the frozen state. |
| `x/Nxb` vs `x/Ni` | **A:** you want raw bytes (N bytes). | **B:** you want decoded instructions (N instructions). | Reading "4 bytes" as "one 4-byte instruction", or predicting `rip + N`. |
| `x/xb` vs `x/xw` | **A:** you want bytes in storage order. | **B:** you want the value as a 32-bit word. | Little-endian reverses the byte order in the word view, so `de ad be ef` in bytes reads as `0xefbeadde` as a word. |
| `x/s` vs `x/Nxb` | **A:** you expect a C string. It stops at the first `00`. | **B:** you want an exact byte count (`N × size`). | `x/s` hides everything after the first NUL, so a "short" string may be only part of the data. |
| Static address vs runtime address | **A (`EXEC`):** the address is fixed, so `readelf` and gdb agree. | **B (`DYN`/PIE):** `readelf` gives an offset, and the runtime address is base + offset. | Using an unrelocated PIE address in `x/` gives "Cannot access memory." |
| gdb vs a normal native run | **A:** gdb disables ASLR by default, so its addresses match `setarch -R`. | **B:** a normal native run has a different base each time, always page-aligned. | Treating a different native pointer as a contradiction when only the base moved. |
| `objdump -d` from a known start vs from a guess | **A:** start at a symbol, the entry point or a section start. | **B:** start mid-instruction (a decode with no known boundary). | It can fail loudly (`(bad)`) or silently (a plausible but wrong instruction such as `nop %edx`). |

### Interleaved Practice Set

> [!question] Problem 1: The program that ended before you looked  
> You are working on a binary with no source. `file` says "ELF 64-bit LSB executable, x86-64, … stripped". You run `run` in gdb and the program prints its output and exits. Then you type `break main`, and gdb says the function is not defined. You set a breakpoint, run again, and type `next`; gdb complains that it cannot find the bounds of the current function. At the stop, `rdi` reads `0x0` and you note that "the first argument is NULL."
>
> Name each mistake and give the corrected sequence.

> [!check]- Answer & Why  
> There are four separate mistakes:
>
> 1. **Breakpoint after `run`.** A program that has already ended cannot be inspected. The breakpoint must exist before `run`.
> 2. **`break main` on a stripped binary.** "Not defined" is the stripped signal. Use `readelf -h` to get the Entry point, then `break *ADDR`.
> 3. **`next` without line information.** It needs line info, which stripping removed. `stepi` needs only an address, so it works.
> 4. **Trusting `rdi=0x0` on the first instruction.** At a function's first instruction the argument registers are not trustworthy yet.
>
> The corrected sequence is `readelf -h` (note the entry address), `break *ENTRY`, `run`, then `stepi` as needed. `ps` would show the paused process in state `t`, which is why inspecting works only now: it is a real process, frozen.

> [!question] Problem 2: Four bytes, five bytes  
> A stripped, non-PIE binary is stopped with `rip = 0x401000`. You run `x/4xb $rip` and gdb prints `bf 2a 00 00`. A teammate says: "Four bytes shown, so `stepi` will land at `0x401004`." You then run `x/xw $rip`.
>
> What does the word view print? Is your teammate right? What is a better way to check than guessing?

> [!check]- Answer & Why
>
> - **Word view:** the bytes are stored `bf 2a 00 00`, and little-endian reverses them for the word view, so `x/xw` prints `0x00002abf`.
> - **Teammate:** wrong. `x/4xb` shows how many bytes you *asked to read* (`N × size`), not how long the instruction is. `bf 2a 00 00 00` is `mov $0x2a,%edi`, which is 5 bytes, so `stepi` lands at `0x401005`. Predicting "current plus a constant" fails because instruction lengths vary.
> - **Better check:** run `x/2i $rip`. `x/Ni` counts instructions, so it shows the decoded instruction and the address of the next one. Then `stepi` and read `rip`. Measure, don't predict.

> [!question] Problem 3: Two different pointers  
> A PIE binary reports `Type: DYN` in `readelf -h`, and `readelf -S` puts `.data` at `0x4010`. In gdb, the first mapping row starts at `0x555555554000`. A friend runs the same binary normally and prints a `.data` pointer with `%p`, getting `0x5581a3c3e010`. Your gdb session shows `0x555555558010` for the same object.
>
> Is something wrong? How would you make the two runs comparable, and what is the quickest sanity check?

> [!check]- Answer & Why  
> Nothing is wrong. The two values disagree only in the load base.
>
> - **Formula:** runtime address = load base + section/symbol *address*. Here `0x555555554000 + 0x4010 = 0x555555558010`, which matches gdb. The friend's base is `0x5581a3c3e010 − 0x4010 = 0x5581a3c3a000`.
> - **Why they differ:** ASLR is on in a normal run, so the base moves each run, but only in whole pages, so the low 12 bits stay fixed. Both addresses end in `010`.
> - **Making them comparable:** gdb defaults ASLR off, so its addresses match a native run under `setarch -R`, not a normal one.
> - **If the arithmetic fails twice:** check `readelf -h` Type and the first mapping row before anything else. Also make sure you used section *addresses*, not file offsets (they differ for `.data` here).

> [!question] Problem 4: Skip the call, or leave it?  
> A stripped binary is stopped on a `call` instruction at `0x40101a`. The call is the 5-byte form (`e8` plus a 4-byte displacement). You want the callee's result but do not care how it computes it, and you want to remain in the caller.
>
> (a) What address do you predict after `nexti`? (b) If you instead `stepi` into the callee and then use `finish`, where do you land? (c) Where do you read the result, and what will `finish` *not* show on this binary?

> [!check]- Answer & Why
>
> - **(a)** `nexti` steps over the call and lands at the next instruction: `0x40101a + 5 = 0x40101f`. It is not `+1`.
> - **(b)** `finish` leaves the function and returns to the caller, so you also land at `0x40101f`. `finish` and `nexti` over the same call land at the same address. What differs is where you issue them: `nexti` at the `call`, `finish` from inside the callee.
> - **(c)** Read the return register (`rax`) after landing. On a stripped binary there is no type information, so gdb has nothing to print as `Value returned`, and you read the register yourself.

### Novel Transfer Challenge

> [!question] The gatekeeper binary  
> You are given `gatekeeper`, a binary you have never seen. `file` says it is a stripped x86-64 executable, and `readelf -h` shows `Type: EXEC` and `Entry point address: 0x401060`. A teammate's notes say the "password check" is a compare at `0x40107a` and that it uses a 32-bit constant stored in `.data` at `0x404010`. The teammate's listing was produced by disassembling from `0x401060`.
>
> Describe, step by step, how you would (1) get a frozen process with `rip` at the program's start, (2) reach the compare without stepping every instruction, (3) read the stored constant if `x/4xb 0x404010` prints `ef be ad de`, and (4) judge whether the teammate's listing near `0x40107a` is trustworthy. Also say whether the same addresses will appear on your teammate's machine.

> [!check]- Answer & Why
>
> 1. **Frozen process at the start.** `break main` will fail on a stripped binary, so use the entry address: `break *0x401060`, then `run`. The breakpoint comes before `run`. At the stop the process is real and paused (`ps` shows `t`), and `rip = 0x401060`.
> 2. **Reach the compare.** Set a second breakpoint, `break *0x40107a`, and `continue`. `continue` proceeds to the next breakpoint. `next` is useless here (no line info), and repeated `stepi` is slower and unnecessary.
> 3. **Read the constant.** The byte view is `ef be ad de`. Little-endian storage means the word view is byte-reversed, so `x/xw 0x404010` prints `0xdeadbeef`. This is the value the compare actually uses, and it is a statement about the stored bytes, not about the order you read them in.
> 4. **Trust the listing.** The listing started at the entry point, which is one of the known-good starts (a symbol, the entry point or a section start), so the decode from there is trustworthy. Check that `0x40107a` is the start of a listed instruction, not an address inside one. At the stop, `x/3i $rip` decodes from the real `rip` and should agree with the teammate's lines. If the listing had started at an arbitrary offset, it could be silently wrong, like the `nop %edx` case.
>
> **Same addresses on the teammate's machine?** Yes. The binary is `EXEC`, so link-time addresses are runtime addresses and ASLR does not move the binary's own code and data. (Stack and library addresses would still vary.) A PIE build would need the load base added, and only the low 12 bits would carry over between runs.
>
> **Report only what you measured.** If you claim a difference between two runs, you need both tables to show it. If you cannot show them, you have no result.
