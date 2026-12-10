## Chapter 5 Synthesis: UART & JTAG Hardware Access

This chapter follows one question: how do you get a live view of a device without wasting time or damaging it? You find the pins, make the text readable, reach the CPU when software stays silent, and decide which rung to climb. The practice items below mix these ideas on purpose, so you practice choosing the right idea rather than just recalling it.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
    A["Goal: see runtime behaviour of a device"] --> B["Blob-only: 0 dollars, no bricking risk"]
    B -->|"goal unmet AND UART looks viable"| C["Find UART pads"]
    C --> C1["Continuity unpowered: find GND"]
    C --> C2["Meter while powered: steady rail is VCC, never connect"]
    C --> C3["Reading moves during boot: TX"]
    C --> C4["RX by elimination"]
    C1 --> D["Match adapter HIGH level to pad rail"]
    C2 --> D
    C3 --> D
    C4 --> D
    D -->|"wrong HIGH level"| X["Possible damage"]
    D --> E["Connect terminal"]
    E -->|"nothing at all"| C
    E -->|"junk on nearly every character"| F["Baud ladder: 115200, 57600, 38400, 9600"]
    E -->|"mostly readable, sparse junk"| N["Noise or cable"]
    F -->|"readable but typing is junk"| G["Check frame: 8N1 vs 7E1"]
    F --> H["Readable console"]
    G --> H
    H -->|"goal unmet AND TAP plus OpenOCD config exist"| I["JTAG/SWD: halts CPU in hardware"]
    I --> J["Free path: Renode, StartGdbServer 3333, GDB"]
    I --> K["Real path: OpenOCD plus adapter plus same GDB commands"]
    H -->|"goal met"| S["Stop"]
    I -->|"no TAP or no config, or timebox spent"| R["Stop or retriage toward another acquisition channel"]
```

Read the map from top to bottom. Each arrow is a decision you make from evidence you already have. You never climb a rung just because it exists.

### Side-by-Side Discrimination Table

**Which access method?**

|  | Blob-only | UART | JTAG/SWD |
| --- | --- | --- | --- |
| What it gives you | Static analysis of the firmware file | A conversation with software (boot log, shell, prompts) | Hardware control of the CPU: halt, read and write registers and memory |
| Cost and risk | $0, no bricking risk | Cheap, low risk, read-mostly | Higher cost, real bricking risk |
| Needs the firmware's cooperation? | No | Yes, the firmware must print or listen | No, the debug port halts the CPU in hardware |
| Extra requirements | None | Right pins, matching logic level, matching baud and frame | A found TAP and a matching OpenOCD target config. Missing either one stalls it dead. |
| Typical failure | Goal needs live values the file can't show | Silent firmware or a secured console | TAP present but no datasheet or config, so it is useless |
| Use it when | It may already be enough (IoTGoat) | You want a cheap probe first | The firmware prints nothing and you need runtime values |

**Pins and what to do with them**

| Pin or signal | How you identify it | What you do with it | Trap |
| --- | --- | --- | --- |
| GND | Continuity on an unpowered board, wired to ground or a known component | Connect to the adapter GND | Skipping it, then seeing nothing at all |
| VCC | Steady rail while powered | Never wire it to the adapter | Powering the board from the adapter by accident |
| TX | Reading moves during boot | Connect to the adapter's RX (pin roles are named from the device's side) | A meter reading on a toggling line is a blend, not a logic level |
| RX | By elimination, and its idle voltage varies by board | Connect to the adapter's TX | Trusting a pinout from the wrong board revision |

**Symptom to likely cause**

| What you see | Suspect first | Next move |
| --- | --- | --- |
| Nothing at all | Pins, GND, TX/RX swap | Go back to pin identification. Changing baud will not help. |
| Junk on nearly every character | Timing (baud) | Walk the ladder 115200, 57600, 38400, 9600 |
| Mostly readable with sparse junk | Noise or cable | Check wiring and cable quality, not baud |
| Readable output but typed input is junk | Frame mismatch | Compare 8N1 and 7E1 |
| Junk only at one boot stage | A different rate at that stage | Repeat the ladder at that stage |

**Free path vs real path for the debug port**

|  | Renode path | OpenOCD path |
| --- | --- | --- |
| Hardware needed | None | Board plus adapter |
| Server | `StartGdbServer 3333` | OpenOCD, which needs a target config for the SoC |
| Client commands | The same GDB commands | The same GDB commands |
| Failure to remember | Closing Renode's console input disposes the machine and its GDB port | A missing TAP or target config stalls it |

### Interleaved Practice Set

> [!question]  
> **Problem 1.** You have an unpowered router board with four unlabeled pads and a 3.3 V USB-serial adapter. A public pinout exists, but it is for a different revision of the board. What do you measure, in what order, and what must you check before connecting any wire? Include one mistake that could damage the adapter or the board.

> [!check]- Answer & Why
>
> - **Order:** Start with continuity on the unpowered board. The pad wired to ground is GND. Then power the board and use the meter. A steady rail is VCC, which you never connect to the adapter. The pad whose reading moves during boot is TX. RX is whatever remains, found by elimination, and its idle voltage varies by board.
> - **Pinout:** The public pinout is a hint only, because pinouts are per revision. The measurement catches a wrong one. Take the free path first, but verify it.
> - **Before connecting:** The adapter's HIGH level must match the pad's rail. Here the adapter's 3.3 V HIGH is right only if the pad's rail is also 3.3 V.
> - **Damage risk:** Putting a wrong HIGH level into a pin can damage it. Wiring VCC to the adapter is also an error, and so is connecting an RS232-level cable to a 3.3 V board. A direct 5 V connection (as the ZDI write-up accepted) is one accepted risk, not a safe default.

> [!question]  
> **Problem 2.** After wiring correctly, your terminal at 115200 shows a few lines of readable boot text, then a stretch of junk, then readable text again. A teammate says "change the baud rate and re-solder the TX wire." A second teammate says the OS's `/proc/cmdline` contains `console=ttyS0,115200`, so the bootloader must use 115200 too. Who is right, and what do you do?

> [!check]- Answer & Why  
> Neither is right.
>
> - **Pattern:** Mostly readable text with sparse junk points to noise or the cable, not baud. A wrong baud rate would make nearly every character junk. So check the wiring and cable before touching the terminal setting, and certainly before re-soldering.
> - **`/proc/cmdline`:** That hint tells you about the kernel stage. The bootloader is a different stage and may use a different rate. It is a hint, not proof.
> - **If junk appears only at one boot stage:** Repeat the baud ladder (115200, 57600, 38400, 9600) at that stage. The ladder rungs differ by at least 50%, so each rung is clearly right or clearly wrong.

> [!question]  
> **Problem 3.** Your UART console works and you see boot text. But the firmware you care about prints no internal values, and you need to know what a variable holds at runtime. You have no JTAG adapter, and you have not yet found a TAP on the board. Your teammate says "JTAG is always better than UART, order an adapter now." Apply the escalation rule. What do you decide, and what could you do for free in the meantime?

> [!check]- Answer & Why  
> The rule is to escalate one rung only if three things hold. The current rung's evidence shows the goal is unmet. The next rung's evidence of viability already exists. And the remaining timebox allows it.
>
> - **Goal unmet:** True. UART cannot show silent firmware's variables.
> - **Next-rung viability:** Not yet met. You have found no TAP, and you do not know that a matching OpenOCD target config exists. Either missing piece stalls JTAG dead even with hardware in hand.
> - **So:** Do not order the adapter yet. First gather viability evidence: look for a TAP and check for an OpenOCD target config for the SoC. If both exist and time remains, escalate. If not, stop or retreat toward another acquisition channel.
> - **Misconception:** "JTAG is always strictly better" is refuted. JTAG carries real bricking risk and cost, and it does not guarantee a result.
> - **Free path:** Emulate with Renode (`StartGdbServer 3333` plus GDB), which uses the same GDB commands you would use on real hardware.

> [!question]  
> **Problem 4.** In a Renode and GDB session on an ARM Thumb binary, you halt at the start of a leaf function and read `lr = 0x08001235`. You expect to find the return address at `$sp`, so you look there. You also try to change a value by writing a register, but the code keeps using the old value. Explain both problems, and say what you would do about each.

> [!check]- Answer & Why
>
> - **Return address:** In a leaf function the return address is still in `lr`, not on the stack. Looking at `$sp` finds nothing useful.
> - **The low bit:** The `1` at the end of `0x08001235` is only a Thumb-mode marker. The real instruction address is `0x08001234`.
> - **Register write failing:** The code re-reads a memory copy of the value, so your register write is overwritten. Write the memory slot instead.
> - **Reminder:** The CPU is halted by the debug port itself, so none of this needs the firmware's cooperation. This is why the debug port is not "UART #2". UART converses with software, while JTAG/SWD controls the CPU. Also keep Renode's console input open, or the machine and its GDB port are disposed.

### Novel Transfer Challenge

> [!question]  
> You get a smart-thermostat board you have never seen. It has a five-pad unlabeled header and no public pinout. The firmware blob is encrypted, so blob-only analysis gets you nowhere. You have a 3.3 V USB-serial adapter, a multimeter, and a two-hour timebox. Continuity on the unpowered board finds one pad wired to ground. While powered, one pad reads steady at 1.8 V, and another pad's reading wobbles during boot. Describe your plan from first probe to final decision. Address the pins, the voltage, readable text, and what you do if the console turns out to be locked behind a login you cannot pass.

> [!check]- Answer & Why
>
> 1. **Rung choice:** Blob-only has already failed the goal, since the blob is encrypted. UART is the cheap, low-risk next rung, and a five-pad header is evidence that it may be viable.
> 2. **Pins:**
>    - The grounded pad is GND.
>    - The pad that reads a steady 1.8 V is a rail, so treat it as VCC and never wire it to the adapter.
>    - The pad whose reading moves during boot is TX. It carries data, so its meter reading is a blend, not a logic level.
>    - Of the remaining pads, find RX by elimination, remembering that its idle voltage varies by board.
> 3. **Voltage:** A 3.3 V adapter into a 1.8 V pad is a wrong HIGH level into a pin, which can cause damage. The adapter's HIGH must match the pad's rail. Do not connect until you have a level-matched adapter or a suitable way to match levels. A direct connection is an accepted risk, not a safe default. (Applying this rule to 1.8 V logic is an extension of the chapter's principle, so confirm the pad's rail with a careful measurement first.)
> 4. **Readable text:** With levels matched, connect to TX only first, since TX is the read-mostly side.
>    - **Nothing at all:** Do not touch baud. Go back to GND, the TX/RX swap, and the pin identification.
>    - **Junk on nearly every character:** Walk the ladder 115200, 57600, 38400, 9600.
>    - **Readable output but junk on typing:** Check the frame (8N1 vs 7E1).
>    - **Mostly readable with sparse junk:** Suspect noise or the cable.
>    - **Junk at only one boot stage:** Repeat the ladder at that stage.
> 5. **If the console is locked:** The escalation rule applies. Goal unmet is true. Now you need next-rung viability evidence before climbing: a found TAP on the board and a matching OpenOCD target config for the SoC. Without both, JTAG stalls dead even with hardware in hand, as in the TP-Link dead-end where the TAP was present but useless without a datasheet. The Keysight secured-UART case shows that escalating past UART does not guarantee anything works next.
> 6. **Decision:** If the TAP and config both exist and time remains in the two-hour box, escalate to JTAG/SWD. If not, stop, or retreat via the stop-and-retriage condition toward an alternate acquisition channel. That choice also leads into the next chapter, which weighs static analysis, emulation, and hardware as peers.
