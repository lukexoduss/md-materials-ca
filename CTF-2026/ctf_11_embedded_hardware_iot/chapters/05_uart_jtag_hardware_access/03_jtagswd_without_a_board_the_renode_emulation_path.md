## JTAG/SWD Without a Board — the Renode Emulation Path

### Advance Organizer

**Goal of this unit:** attach a debugger to a small ARM chip that is pretending to be real hardware, stop it mid-run, read a register, and change a value in memory. You do this on a firmware that has no serial-output code at all, which is why UART could never give you this control.

**Refreshers (one sentence each).**

- *ch05.it01, Finding UART Without Hardware:* UART gave you a text conversation with software that chooses to talk, such as a boot console or a login prompt.
- *ch00.it01, The Operated Call Stack:* each function call saves a return address, and you can read that address to see where execution will resume.

**Three new ideas, defined once.**

| Term | Plain meaning |
| --- | --- |
| **Debug port (JTAG or SWD)** | A few pins on the chip wired to a circuit *inside* the CPU that can freeze it and read or write its registers and memory. **JTAG** uses 4 signal wires (TCK, TMS, TDI, TDO) and is an industry standard. **SWD** (Serial Wire Debug) uses 2 signal wires (SWDIO, SWCLK) and is ARM-specific. Both also need a shared ground. |
| **GDB stub** | GDB is a debugger. It talks a text protocol over a TCP port to a *stub*, a small server that turns "read register r0" into whatever the target needs. |
| **OpenOCD** | The stub for *real* hardware. It turns GDB's requests into JTAG/SWD signals sent through a USB adapter. |

In this unit the stub is **Renode**, a free emulator that pretends to be the chip and offers the same GDB port. You use the same GDB commands either way.

**When this applies:** you hold firmware for an ARM Cortex-M chip (a small microcontroller core), and you need to *see or change runtime state* that the device never prints.

**Time budget (novice):** about 60 minutes. Roughly 10 for downloads, 10 for build and Renode, 25 for the GDB work, 15 for reading. See the stop conditions in the Boundary section.

**Observation record.** Everything labelled *observed* ran on 2026-12-05 in an Ubuntu 24.04.5 x86_64 container. Ubuntu is Debian-family, so the `apt` package names should match Debian 12 and Kali, but the versions may differ ([Unverified] on Kali). I had no physical board, so the real-hardware path is labelled **REAL** and shows only what I could observe.

```mermaid
flowchart LR
  G["GDB on your PC"]
  G -->|"TCP 3333, GDB protocol"| R["FREE: Renode GDB stub"]
  R --> EC["Emulated Cortex-M core"]
  G -.->|"same commands"| O["REAL: OpenOCD GDB stub"]
  O -->|USB| S["ST-Link adapter"]
  S -->|"SWDIO, SWCLK, GND"| D["Debug port on the chip"]
  D --> RC["Real Cortex-M core"]
```

*The solid path is the free route. The dotted path is the real one. GDB cannot tell which stub it is talking to, so the skills transfer.*

### Entry Prediction

> [!question] Entry Prediction  
> The lab firmware you are about to meet contains **no code that writes to any serial port**. It only increments a counter and compares it to `0x1337`. You attach a debugger over JTAG/SWD.  
> (a) Can you still read the counter's value? (b) Can you change it while the CPU is paused, and would the program's behavior change? (c) Predict what is stored on the stack at `$sp` when you pause inside the *innermost* function, using your x86 habit that "the return address is on the stack."

> [!check]- Answer & Why  
> (a) Yes. The debug port reaches the CPU's registers and memory directly, with no help from the firmware. (b) Yes. Memory written while the CPU is frozen is what the CPU reads when it resumes. (c) The x86 habit **fails** here. In the innermost function the return address is still in the **LR register** and was never pushed, so `$sp` points at something else. The Worked Example shows `x/wx $sp` returning `0x00000000`.

### Conceptual Why + Worked Example

**Why the debug port beats UART.** UART is software talking. If the firmware has no console, UART shows nothing. The debug port works *underneath* the software. It halts the CPU hardware itself, so it needs no cooperation from the code.

**Why a decision is needed here.** The trigger is firmware that prints nothing and a question about its *runtime* values.

| Alternative | Rejected because |
| --- | --- |
| UART console | The firmware has no serial code, so there is nothing to read. |
| Disassembly only (established skill) | It shows instructions but never the values flowing through registers during a run. |
| Patching in print statements | It needs a rebuild, and you cannot rebuild someone else's shipped firmware. |

> **Artifact note.** I tried to use a prebuilt retired-challenge firmware, but Renode's demo binaries are hosted on `dl.antmicro.com`, which was blocked in my build sandbox. So the worked example uses a 17-line lab program shown in full. It is **not** a retired challenge, and this is the one place this unit departs from the real-artifacts rule. The Exit Check points at real retired material.

#### Step 1 — Tools (FREE)

```bash
# Base: Ubuntu 24.04.5 (Debian-family). Fresh images need `apt-get update` first;
# without it I observed: "E: Unable to locate package gcc-arm-none-eabi"
apt-get update && apt-get install -y gcc-arm-none-eabi gdb-multiarch binutils-arm-none-eabi
arm-none-eabi-gcc --version | head -1
# observed: arm-none-eabi-gcc (15:13.2.rel1-2) 13.2.1 20231009
# gdb-multiarch observed: 15.1-1ubuntu1~24.04.1
```

`gdb-multiarch` is simply the GDB package that understands ARM. Why it works across architectures is a later unit. For now, treat it as the GDB program.

```bash
# Renode 1.17.1, portable Linux build (bundles its own .NET runtime)
curl -sL -o renode.tar.gz \
  https://github.com/renode/renode/releases/download/v1.17.1/renode-1.17.1.linux-portable.tar.gz
tar xzf renode.tar.gz && cd renode_1.17.1-portable && ./renode --version
# observed:
# Renode v1.17.1
#   build: 1.17.1+20261123gite91f8232b
#   build type: Release
#   runtime: .NET 10.0.15
```

#### Step 2 — The target firmware

`main.c` (the whole program). `check_pin` is the innermost function, and `step` calls it.

```c
extern unsigned int _estack;
volatile unsigned int counter = 0;
volatile unsigned int secret_ok = 0;

__attribute__((noinline)) unsigned int check_pin(unsigned int pin) {
    if (pin == 0x1337) { secret_ok = 1; }
    return secret_ok;
}
__attribute__((noinline)) void step(unsigned int n) {
    counter += n;
    check_pin(counter);
}
void reset_handler(void) { for (;;) { step(1); } }

__attribute__((section(".vectors"), used))
void (*const vectors[])(void) = { (void (*)(void))&_estack, reset_handler };
```

`link.ld` places code at `0x08000000` (flash) and variables at `0x20000000` (RAM). That is where the emulated STM32F4 expects them.

```
MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 1M
         RAM (rwx)  : ORIGIN = 0x20000000, LENGTH = 128K }
_estack = ORIGIN(RAM) + LENGTH(RAM);
SECTIONS {
  .text : { KEEP(*(.vectors)) *(.text*) *(.rodata*) } > FLASH
  .bss  : { *(.bss*) *(COMMON) } > RAM
}
```

```bash
arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -O0 -g -nostdlib -T link.ld main.c -o fw.elf
arm-none-eabi-nm fw.elf | sort
# observed:
# 08000000 T vectors
# 08000008 T check_pin
# 08000034 T step
# 08000060 T reset_handler
# 20000000 B counter
# 20000004 B secret_ok
# 20020000 T _estack
```

#### Step 3 — Start the emulated chip

```bash
# /tmp/lab/lab.resc
using sysbus
mach create "stm32f4"
machine LoadPlatformDescription @/tmp/lab/stm32f4_nosvd.repl
sysbus LoadELF @/tmp/lab/fw.elf
machine StartGdbServer 3333
```

`stm32f4_nosvd.repl` is the stock `platforms/cpus/stm32f4.repl` with one line removed:

```bash
grep -v 'ApplySVD' platforms/cpus/stm32f4.repl > /tmp/lab/stm32f4_nosvd.repl
```

I removed that line because the stock file downloads a peripheral-description file at startup. With no route to that host I observed five retries, each ending in `server name resolution error`, and the load stalled.

Keep the process alive and launch it:

```bash
(sleep 90 | ./renode --disable-xwt --plain --console /tmp/lab/lab.resc) &
# observed (key lines):
# sysbus: Loading block of 108 bytes length at 0x8000000.
# sysbus: Loading block of 8 bytes length at 0x20000000.
# stm32f4: GDB server with all CPUs started on port :3333
```

The `sleep | renode` pipe matters. Without it, Renode exits when its input closes. I observed `stm32f4: Disposed.` in that case, and the GDB port vanished with it.

#### Step 4 — Attach, stop, read, write

```bash
# /tmp/lab/session.gdb  (GDB commands; run: gdb-multiarch -q -batch -x session.gdb)
set pagination off
file /tmp/lab/fw.elf
target remote 127.0.0.1:3333
break check_pin
continue
info registers pc sp lr r0
bt
x/2i $pc
print/x counter
set var counter = 0x1336
continue
info registers r0
print secret_ok
```

Observed output (trimmed where marked):

```
reset_handler () at main.c:15
Breakpoint 1 at 0x8000010: file main.c, line 6.

Breakpoint 1, check_pin (pin=1) at main.c:6
pc             0x8000010           0x8000010 <check_pin+8>
sp             0x2001ffd8          0x2001ffd8
lr             0x8000053           0x8000053 <step+30>
r0             0x1                 1
#0  check_pin (pin=1) at main.c:6
#1  0x08000052 in step (n=1) at main.c:12
#2  0x0800006a in reset_handler () at main.c:16
#3  0x00000000 in ?? ()
Backtrace stopped: previous frame identical to this frame (corrupt stack?)
=> 0x8000010 <check_pin+8>:	ldr	r3, [r7, #4]
   0x8000012 <check_pin+10>:	movw	r2, #4919	@ 0x1337
$1 = 0x1
$2 = 0x1336            <- after `set var counter = 0x1336`
Breakpoint 1, check_pin (pin=4919) at main.c:6
r0             0x1337              4919
$3 = 0
```

### How to read that transcript

| Observed line | What it proves |
| --- | --- |
| `reset_handler () at main.c:15` right after attach | The CPU was **frozen at its very first instruction**. The attach halted it before any firmware code ran. |
| `r0 = 1`, `pin=1` | You read a live register. The argument arrived the way the ARM calling convention says (first argument in `r0`). |
| `lr 0x8000053 <step+30>` | LR holds where `check_pin` will return. The low bit is set (`…53`). That bit is only the Thumb-mode marker, and GDB's backtrace shows the real address `…52`. |
| `$2 = 0x1336`, then `pin=4919` | You wrote RAM while the CPU was paused. The next call received `0x1337`, so the program's own data changed. |
| `$3 = 0` | `secret_ok` is still 0 *at this breakpoint*, because the `if` has not executed yet. |

For the operated-stack link, break in `step` instead (observed, separate run):

```
Breakpoint 1, step (n=1) at main.c:11
lr             0x800006b           0x800006b <reset_handler+10>
0x2001fff0:	0x2001fff8	0x0800006b       <- x/2wx $sp+8
   0x8000034 <step>:	push	{r7, lr}
```

`step` is not an innermost function. Its first instruction pushes LR to the stack, and the saved copy `0x0800006b` appears there. That is the ch00 stack frame, now on ARM. `check_pin`, by contrast, never pushes LR. That is why `x/wx $sp` showed `0x00000000` there, not a return address.

> **The failed path (read this).** *Wrong hypothesis:* "JTAG is just a second serial console, so I will see text scrolling." *Evidence that kills it:* the firmware contains no print code, yet you halted the CPU, read `r0` and `lr`, and rewrote RAM. There was no text stream at any point. *Correction:* UART is a conversation with software. JTAG/SWD is **hardware control of the CPU**. Control, not conversation, is the difference.

### Faded Example

The lab firmware has a sneaky detail. Your goal is to make `secret_ok` become 1 **while `pin` is still 1**, using a write at the first `check_pin` breakpoint. First try the register. Then fill in the blanks.

```
break check_pin
continue
x/wx ____            # blank 1: show the memory slot that holds the argument
set var ____ = 0x1337   # blank 2: overwrite it
next
next
print secret_ok
```

> [!question] Fill the blanks  
> Fill in blank 1 and blank 2. Then predict what `print secret_ok` shows if you had instead typed `set var $r0 = 0x1337` before the two `next` commands. Use this unoptimized disassembly of the function:  
> `+6: str r0, [r7, #4]` and `+8: ldr r3, [r7, #4]`.

> [!check]- Answer & Why  
> Blank 1: `$r7+4`. Blank 2: `pin`, which is the same slot. The function stores `r0` into the stack slot `[r7+4]` in its first instructions, then **re-reads the slot** at `+8` for the comparison. Writing `r0` at the breakpoint is therefore too late, because the program no longer looks at `r0`.  
> *Observed, register version:* after `set var $r0 = 0x1337` and two `next`s, `print secret_ok` gave `$3 = 0`.  
> *Observed, memory version:* after `set var pin = 0x1337` and two `next`s, `print secret_ok` gave `$1 = 1`. In the same run `x/wx $r7+4` had shown `0x2001ffdc: 0x00000001`, so that slot held the original `pin`.  
> The rule: **write where the code reads, not where the value was originally delivered.**

### Boundary Conditions & Failure Modes

**The REAL path (needs hardware; labelled, not observed end to end).** The STM32F4 Discovery board has an ST-Link adapter built in, so it needs no extra wiring. For other targets you wire SWDIO, SWCLK and ground. Check the chip's voltage first (3.3 V vs 5 V hazard from ch05.it01).

```bash
# Base: Ubuntu 24.04.5, package openocd 0.12.0-1build2
openocd -f interface/stlink.cfg -f target/stm32f4x.cfg
```

Observed with **no adapter attached**, the log ended like this:

```
Info : auto-selecting first available session transport "hla_swd". ...
Info : Listening on port 6666 for tcl connections
Info : Listening on port 4444 for telnet connections
Info : clock speed 2000 kHz
Error: open failed
```

With a working adapter and board, the log should continue past `clock speed` and report finding the target. OpenOCD's documented default GDB port is 3333. I could not observe that success log without hardware ([Unverified here]). Then run the same GDB session from Step 4, but skip `load` unless you intend to **replace** what is in the chip's flash.

| Symptom | Cause | Check or fix |
| --- | --- | --- |
| `could not connect: Connection timed out` (observed) | The stub is not running, or Renode exited. | List listening ports: `grep -i ':0D05' /proc/net/tcp` (port 3333 is hex `0D05`). Empty means restart Renode. |
| Renode stalls with `Retrying download in…` (observed) | Platform file fetches a remote description at startup. | Use a local copy without the `ApplySVD` line. |
| `x/wx $sp` shows `0x0` (observed) | Innermost function never pushed LR. | The return address is in `lr`. Look there. |
| Register write has no effect (observed) | The code re-reads a memory copy. | Write the memory slot, as in the Faded Example. |
| Real board: `Error: open failed` | No adapter, wrong cable, or no permission. | Check adapter presence first. |
| Real board attaches but reads fail | The chip may have its debug port **locked**, the same defensive idea as a console lockout. | Treat it as a defensive measure, not a bug. |

The emulator models only the peripherals listed in the platform file, so code that touches an unlisted peripheral may behave differently than on real silicon.

**Stop and re-triage if:**

- the Renode log does not show `GDB server … started on port :3333` within about 60 seconds, or
- you are 20 minutes in with no GDB connection, or
- GDB connects but never reaches `Breakpoint 1` within about 10 seconds of `continue`.

In any of these cases, stop and work from the captured transcripts above. They contain the real observed output.

### Exit Check (Unassisted Problem & Transfer)

> [!question] Unassisted problem  
> You are halted at the breakpoint in `step` (`sp = 0x2001ffe8`). The first three instructions are `push {r7, lr}`, `sub sp, #8`, `add r7, sp, #0`. (a) At what address is the saved return address, and what is its value? (b) Why does `bt` print `0x0800006a` for the caller frame when that slot holds `0x0800006b`? (c) Why would the same question about `check_pin` have no stack answer?

> [!check]- Answer & Why  
> (a) `push {r7, lr}` stores r7 then lr. `sub sp, #8` then moves `sp` down by 8. So the saved LR sits at `sp+12 = 0x2001fff4`, with saved r7 just below it at `0x2001fff0`. The observed read `x/2wx $sp+8` gave `0x2001fff0: 0x2001fff8 0x0800006b`, which confirms saved r7 first and the return address `0x0800006b` second. (b) The low bit is the Thumb-mode marker, not part of the address, so GDB shows `…6a`. (c) `check_pin` is a leaf (it calls nothing), so it only pushes `r7`. Its return address stays in LR until `bx lr`.

> [!question] Transfer problem  
> MITRE's public eCTF 2023 "PARED" and 2024 "insecure example" repositories hold retired embedded-CTF reference firmware for boards you do not own. I confirmed that both repositories exist, but I did not verify which chip each targets ([Unverified]). Name the two facts you must establish before this unit's Renode path can apply to such firmware. Then say what you would still do if both fail.

> [!check]- Answer & Why  
> (1) The CPU core must be one Renode has a platform description for, or a close match. Check the chip named in the repo's build files or README. (2) You need a loadable image with its load address and entry point (an ELF is easiest). A headerless blob needs those values supplied by hand. If either fails, you can still read the source and disassembly statically, but you lose runtime inspection of values. Deciding between approaches in general is the next unit's job.

### Retention Anchors

**Decision triggers**

- Firmware prints nothing and you need runtime values → use the debug port, not UART.
- Free path: Renode plus `StartGdbServer 3333` plus GDB. Real path: OpenOCD plus an adapter plus the same GDB commands.

**Invariants**

- The debug port halts the CPU hardware, so it needs no cooperation from the firmware.
- A successful attach shows the CPU stopped at its first instruction.
- On ARM Thumb code, a return address in `lr` has its low bit set. That bit is only a mode marker.

**Common error traps**

- Believing JTAG is "UART #2". It controls the CPU. UART converses with software.
- Writing a register when the code re-reads a memory copy. Write the memory slot.
- Expecting the return address at `$sp` in a leaf function. It is still in `lr`.
- Letting Renode's console input close, which disposes the machine and its GDB port.
