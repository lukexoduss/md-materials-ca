## Baud Rate & Framing — Getting Readable Text

### Advance Organizer

**Goal.** When a UART console shows bytes that are not words, decide in about 15 minutes whether the cause is *timing* (the baud rate) and name the next rate to try.

**Refresher.** In ch05.it01 you located the TX, RX and GND pads on a board and checked the 3.3 V logic level, all without owning the hardware.

**Applies when:** bytes are arriving but they are not readable. **Does not apply when:** nothing arrives at all. That is a pin, ground or TX/RX-swap problem, so go back to ch05.it01.

**New terms, taught here:**

- **UART frame, "8N1".** A UART has no clock wire, so each byte travels as a self-contained 10-slot frame. The line idles high. One low *start slot* wakes the receiver. Then come 8 data slots, least-significant bit first. There is **N**o parity slot, and one high *stop slot* ends the frame. That is 8 data bits, N parity, 1 stop bit.
- **Baud rate.** The number of slots per second. For UART one slot is one bit, so the slot width is $T_{slot} = 1/\text{baud}$.
- **Garbage-as-mismatch heuristic.** If nearly *every* character is unreadable, suspect the receiver's timing before the wiring.
- **Baud ladder.** The short list of rates worth trying, in order: **115200 → 57600 → 38400 → 9600**.

| Baud | Slot width | Bytes/s (10 slots per byte) |
| --- | --- | --- |
| 9600 | 104.17 µs | 960 |
| 38400 | 26.04 µs | 3,840 |
| 57600 | 17.36 µs | 5,760 |
| 115200 | 8.68 µs | 11,520 |

*(Computed with Python 3.12.3, observed.)*

**Timebox (novice):** 15 minutes. Each rung usually costs one power-cycle plus about a minute of reading, so the full ladder takes about 5 minutes.

**Stop and re-triage if:** the screen is blank (not a baud problem), or all four rungs *and* the 7E1 frame variant are still unreadable (see Boundary Conditions).

**Three labelled paths.** No purchase is required to learn this unit.

- `[FREE-SIM]` A pure-Python simulator that I ran. The outputs below are observed.
- `[CAPTURED-REAL]` Public forum threads that record real interactions.
- `[REAL-HW]` The bench procedure. It needs a 3.3 V USB-TTL adapter, so it is never the only route.

---

> [!question] Entry Prediction  
> A device prints its U-Boot banner at **115200**. You open your terminal at **9600** and see a few scattered symbols. Predict two things:
>
> 1. Is this more likely a wiring fault or a timing mismatch?
> 2. Compared with the real 34-byte line, will the terminal show *more* or *fewer* characters?

> [!check]- Answer & Why
>
> 1. **Timing mismatch.** The wire is identical to the one that works at 115200. Only the receiver's slot length changed.
> 2. **Fewer.** The receiver samples every 104 µs, which is 12 real slots, so it catches roughly 1/12 as many frames. The simulator measured 3 received bytes for a 34-byte line, and $34/12 \approx 2.8$. The count scales with the receiver rate, which becomes a direction hint later in the unit.

---

### Conceptual Why + Worked Example

**Why mismatch makes garbage (concrete → representational → abstract).**

*Concrete.* Two people tap a message on a table with no metronome. One taps twice as fast as the other expects. The listener hears the right number of taps but groups them wrongly.

*Representational.* The figure shows one real byte, `H` = 0x48, with two receivers watching it. The receiver on the right rate samples mid-slot and reads 0x48. The receiver running twice too fast samples inside the same slots twice.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 700 215" role="img" aria-label="(svg_diagram) UART frame for byte 0x48 with sample points of a correct receiver and a receiver running twice too fast" font-family="sans-serif" font-size="12">  
<title>(svg_diagram) Frame for H (0x48): where a correct receiver and a 2x-too-fast receiver sample</title>  
<g stroke="currentColor" stroke-opacity="0.25" stroke-dasharray="3 3">  
<line x1="60" y1="30" x2="60" y2="205" /><line x1="110" y1="30" x2="110" y2="205" /><line x1="160" y1="30" x2="160" y2="205" /><line x1="210" y1="30" x2="210" y2="205" /><line x1="260" y1="30" x2="260" y2="205" /><line x1="310" y1="30" x2="310" y2="205" /><line x1="360" y1="30" x2="360" y2="205" /><line x1="410" y1="30" x2="410" y2="205" /><line x1="460" y1="30" x2="460" y2="205" /><line x1="510" y1="30" x2="510" y2="205" /><line x1="560" y1="30" x2="560" y2="205" />  
</g>  
<g fill="currentColor" text-anchor="middle">  
<text x="35" y="22">idle</text><text x="85" y="22">start</text><text x="135" y="22">D0</text><text x="185" y="22">D1</text><text x="235" y="22">D2</text><text x="285" y="22">D3</text><text x="335" y="22">D4</text><text x="385" y="22">D5</text><text x="435" y="22">D6</text><text x="485" y="22">D7</text><text x="535" y="22">stop</text>  
</g>  
<path d="M10,40 H60 V100 H260 V40 H310 V100 H410 V40 H460 V100 H510 V40 H650" fill="none" stroke="currentColor" stroke-width="2.5" />  
<text x="60" y="118" fill="currentColor">Receiver at the right rate: one sample per slot, mid-slot</text>  
<g fill="currentColor"><circle cx="135" cy="130" r="4" /><circle cx="185" cy="130" r="4" /><circle cx="235" cy="130" r="4" /><circle cx="285" cy="130" r="4" /><circle cx="335" cy="130" r="4" /><circle cx="385" cy="130" r="4" /><circle cx="435" cy="130" r="4" /><circle cx="485" cy="130" r="4" /></g>  
<g fill="currentColor" text-anchor="middle"><text x="135" y="150">0</text><text x="185" y="150">0</text><text x="235" y="150">0</text><text x="285" y="150">1</text><text x="335" y="150">0</text><text x="385" y="150">0</text><text x="435" y="150">1</text><text x="485" y="150">0</text><text x="620" y="150">= 0x48 "H"</text></g>  
<text x="60" y="172" fill="currentColor">Receiver 2x too fast: samples every half slot, only the first 5 slots are covered</text>  
<g fill="currentColor"><circle cx="97.5" cy="184" r="3.5" /><circle cx="122.5" cy="184" r="3.5" /><circle cx="147.5" cy="184" r="3.5" /><circle cx="172.5" cy="184" r="3.5" /><circle cx="197.5" cy="184" r="3.5" /><circle cx="222.5" cy="184" r="3.5" /><circle cx="247.5" cy="184" r="3.5" /><circle cx="272.5" cy="184" r="3.5" /></g>  
<g fill="currentColor" text-anchor="middle"><text x="97.5" y="204">0</text><text x="122.5" y="204">0</text><text x="147.5" y="204">0</text><text x="172.5" y="204">0</text><text x="197.5" y="204">0</text><text x="222.5" y="204">0</text><text x="247.5" y="204">0</text><text x="272.5" y="204">1</text><text x="400" y="204">first sampled bits (LSB first)</text><text x="620" y="204">= 0x80</text></g>  
</svg>

*Abstract.* The receiver finds the start slot's falling edge, waits half a slot of *its own* width, then samples once per its own slot width. If its slot width differs from the sender's, the sample points slide across the real slots. A wrong-rate receiver does not report an error. It just returns *different bytes*.

#### Run it `[FREE-SIM]`

Observed on Ubuntu 24.04.5 LTS with Python 3.12.3, standard library only, so no `pip install` is needed. It should run unchanged on Debian or Kali because it uses no third-party package `[Inference: not run on Kali]`.

```python
#!/usr/bin/env python3
"""Bit-level UART 8N1 mismatch simulator. stdlib only.
usage: baudsim.py SENDER_BAUD RECEIVER_BAUD [text]"""
import sys, bisect

def frames(data, baud):
    """Return (edge_times, levels_after_edge) for back-to-back 8N1 frames, LSB first."""
    tb = 1.0 / baud
    t = 0.0
    edges = [(-1.0, 1)]          # idle high before t=0
    level = 1
    for b in data:
        bits = [0] + [(b >> i) & 1 for i in range(8)] + [1]  # start, D0..D7, stop
        for bit in bits:
            if bit != level:
                edges.append((t, bit)); level = bit
            t += tb
    return [e[0] for e in edges], [e[1] for e in edges], t

def level_at(times, lv, t):
    i = bisect.bisect_right(times, t) - 1
    return lv[i] if i >= 0 else 1

def receive(times, lv, end, rx_baud):
    tr = 1.0 / rx_baud
    out, errs = [], 0
    t = -0.5
    while t < end:
        # find next falling edge (start bit) at/after t
        j = bisect.bisect_left(times, t)
        t0 = None
        while j < len(times):
            if lv[j] == 0 and times[j] >= t and times[j] >= 0:
                t0 = times[j]; break
            j += 1
        if t0 is None: break
        if level_at(times, lv, t0 + tr/2) != 0:   # false start
            t = t0 + tr/2; continue
        val = 0
        for i in range(8):
            val |= level_at(times, lv, t0 + tr*(1.5+i)) << i
        stop_ok = level_at(times, lv, t0 + tr*9.5) == 1
        if not stop_ok: errs += 1
        out.append((val, stop_ok))
        t = t0 + tr*9.5
    return out, errs

def show(rx):
    s = ''.join(chr(v) if (32 <= v < 127 or v in (10,13)) and ok else '\u2592' for v, ok in rx)
    return s.replace('\r', '').replace('\n', '')

if __name__ == '__main__':
    sb, rb = float(sys.argv[1]), float(sys.argv[2])
    text = (sys.argv[3] if len(sys.argv) > 3 else "Hit any key to stop autoboot:  0") + "\r\n"
    data = text.encode()
    times, lv, end = frames(data, sb)
    rx, errs = receive(times, lv, end, rb)
    hi = sum(1 for v, _ in rx if v >= 0x80)
    print(f"tx={sb:g} rx={rb:g} sent={len(data)}B got={len(rx)}B framing_errs={errs} high_bit={hi} | {show(rx)}")
```

The test line is the standard U-Boot autoboot prompt. The same prompt appears in a real boot log in a TI E2E thread (`[CAPTURED-REAL]`, where an AM625 developer changed the board's serial speed to 921600 while the terminal stayed at 115200 and got garbled output). [ti](https://e2e.ti.com/support/processors-group/processors/f/processors-forum/1570995/am625-baud-rate-changed-from-115200-to-921600-which-files-should-be-modified)

**Worked example. The device is at 115200 and you open the terminal at 9600.**

**Step 1: the single-byte arithmetic (why one `H` becomes two junk bytes).** Take the figure's second row. The receiver at 230400 has half-width slots, so its samples fall at 0.75, 1.25, … 4.25 real slot-widths after the start edge. Each lands in a real slot as follows:

| Receiver sample | Lands in real slot | Value read |
| --- | --- | --- |
| start check (0.25) | start slot | 0 ✓ |
| data bit 0 (0.75) | start slot | 0 |
| bits 1–2 (1.25, 1.75) | D0 | 0, 0 |
| bits 3–4 (2.25, 2.75) | D1 | 0, 0 |
| bits 5–6 (3.25, 3.75) | D2 | 0, 0 |
| bit 7 (4.25) | D3 | 1 |
| stop check (4.75) | D3 | 1 → "valid" |

Only bit 7 is 1, so the receiver reports $0\text{x}80$. The stop check passes, so *no framing error is raised*. The receiver then re-arms at the next falling edge inside the same real frame and decodes a second byte. Observed: `H sent at 115200, received at 230400 -> [('0x80', True), ('0x98', True)]`.

The generalisation is that ASCII text never has bit 7 set, so a flood of bytes ≥ 0x80 is the signature of misaligned sampling.

**Step 2: run the ladder `[FREE-SIM]`.** Observed output (device = 115200):

| Terminal rate | Observed (`baudsim.py 115200 <rate>`) | Chars out of 34 |
| --- | --- | --- |
| 9600 | `▒▒G` | 3 |
| 38400 | `▒▒▒▒▒▒▒▒▒▒` | 10 |
| 57600 | `▒` × 15 | 15 |
| **115200** | `Hit any key to stop autoboot: 0` | **34** |
| 230400 | `▒` × 53 | 53 |

**Step 3: the decision.**

- *Trigger artifact:* almost every character is junk, and the count is far below 34.
- *Direction:* too few characters means the terminal is too slow, so step **up**.
- *Rate to name:* **115200**, not 38400. It is the highest-prior rung: a U-Boot answer on an Avnet forum says the default is 115,200, and an OpenWrt user's `fw_printenv` listing shows `baudrate=115200`. [element14](https://community.element14.com/products/devtools/avnetboardscommunity/avnetboard-forums/f/software-application-development/37476/u-boot-bad-characters/134073)[openwrt](https://forum.openwrt.org/t/garbled-first-part-of-uart-boot-output/132873)
- *Alternatives rejected:*
  - Walking 9600 → 19200 → 38400 → 57600 burns three power-cycles.
  - Re-soldering is rejected because the garbage changed with the terminal setting alone.
  - Running `baudrate.py`, the devttys0 script that is run against /dev/ttyUSB0 and reports the closest common rate, is rejected here. It needs a live device and a Python 2.7 environment, which is too much setup for a first test. Use it later if the manual ladder fails. [github](https://swisskyrepo.github.io/HardwareAllTheThings/debug-interfaces/uart)

**Step 4: the real procedure `[REAL-HW]`.** Base image Kali or Debian; package `picocom` from `apt` (version not pinned). **Not executed in the authoring sandbox** because there is no adapter, so no output is claimed. Use the `[CAPTURED-REAL]` threads for real screen captures. A 3.3 V USB-TTL adapter is required, and never connect a 5 V or RS232-level cable to the pads.

```bash
ls /dev/ttyUSB*     # identify the adapter node
sudo picocom --baud 115200 --flow n --parity n --databits 8 /dev/ttyUSB0
# power-cycle the device; leave with Ctrl-A then Ctrl-X; repeat with --baud 57600, 38400, 9600
```

One adapter note from a public guide: on Ubuntu or Debian a non-root user needs to be in the dialout group to open serial ports. [github](https://swisskyrepo.github.io/HardwareAllTheThings/debug-interfaces/uart)

#### Failed path: "the garbage means the wiring or the device is broken"

Evidence against it:

1. In the simulator the "wire" is the same in every row. Only the receiver's slot width changed, and the output went from junk to clean.
2. In a real thread on a TP-Link TL-WR740N v4.23 router, the owner could not read the stock console, then got readable output purely by changing the terminal's serial settings to 7E1. The wires were never touched. [openwrt](https://forum.openwrt.org/t/garbled-first-part-of-uart-boot-output/132873)

This corrects the misconception. Garbled output usually means the *receiver is mis-timed or mis-framed*. Re-soldering is the most expensive and least likely fix.

---

### Faded Example

**Scenario `[FREE-SIM]`.** You do not know the device's rate. You have tried three terminal rates and recorded the same boot line each time. A vendor log tells you the true line is **34 bytes** including CR LF.

| Terminal rate | Observed (`baudsim.py 57600 <rate>`) | Chars |
| --- | --- | --- |
| 9600 | `)▒▒▒▒▒` | 6 |
| 38400 | `` `▒▒▒P▒▒▒A▒▒▒▒▒▒▒▒▒▒▒ `` | 20 |
| 115200 | `▒` × 53 | 53 |

- **Step 1 (given):** Nearly every character is junk at all three rates, so by the heuristic this is a timing mismatch, not a wiring fault.
- **Step 2 (given):** The character count grows as the terminal rate grows. The true count (34) sits *between* the 38400 result (20) and the 115200 result (53).
- **Step 3 (you):** Name the next rate and say why you reject the other rungs.
- **Step 4 (you):** State your stop-and-re-triage condition for this device.

> [!question] Fill in Steps 3 and 4  
> Which rate do you try next, which ladder rungs do you rule out (and why), and when do you stop?

> [!check]- Answer & Why  
> **Step 3:** Try **57600**. It is the only ladder rung between 38400 (too slow, 20 chars) and 115200 (too fast, 53 chars). 9600 is ruled out because it was already tried and gave even fewer characters. The count rises monotonically with the receiver's rate, so the true rate must be bracketed. Simulator confirmation: `tx=57600 rx=57600` gives the clean line with `framing_errs=0`.
>
> **Step 4:** Stop and re-triage if 57600 is still garbled. Then the device is probably not on the ladder (an odd rate or a different frame), or the stage you are watching uses a different setting (see below).
>
> `[Inference]` The "count scales with receiver rate" hint comes from the idealised simulator. Real devices add noise, so treat it as a tiebreaker, not a measurement.

---

### Boundary Conditions & Failure Modes

```mermaid
flowchart TD
  A["Power-cycle device, terminal at 115200 8N1"] --> B{"What does the screen show?"}
  B -->|"nothing at all"| X["Not a baud problem: recheck pins, GND, TX/RX swap (ch05.it01)"]
  B -->|"readable words"| OK["Record rate + frame, move on"]
  B -->|"symbols in nearly every line"| C["Mismatch suspected: walk ladder 57600, 38400, 9600"]
  B -->|"mostly readable, sparse junk"| N["Noise or cable: shorten, reroute, check GND"]
  C --> D{"Readable on some rung?"}
  D -->|yes| OK
  D -->|"no after 4 rungs"| E["Try frame 7E1 at 115200"]
  E --> F{"Readable?"}
  F -->|yes| OK
  F -->|no| S["STOP: re-triage (stage-specific rate, odd rate, electrical)"]
```

| Failure mode | Real evidence (`[CAPTURED-REAL]`) | What to do |
| --- | --- | --- |
| **Right rate, wrong frame.** "7E1" means 7 data bits, **E**ven parity, 1 stop. | In the TL-WR740N thread, 7E1 made the router's output readable, but typed input only worked in 8N1, so the owner used two adapters (one per direction). A later poster with a 4.21 board saw different junk in both modes and stayed stuck, so treat that cause as `[Unverified]`. | Try 8N1, then 7E1, at the best rate. Do not assume 7E1 is universal. |
| **Rate differs per boot stage.** | On a Zedboard, the first-stage loader printed correctly but the U-Boot stage printed junk. The TL-WR740N poster also saw junk for roughly the first 10 seconds of boot, then clean text once the system came up. | Repeat the ladder at the stage that is garbled. Do not conclude the wiring is bad. |
| **Intermittent junk at the right rate.** | A Cisco console thread shows `r&oot@xyx# # he&0` at 115200, and replies point to cable length, interference, serial settings and testing with a loopback. Mostly readable text with a few bad characters is noise, not a baud mismatch. | Shorten and reroute the cable, check ground, check the adapter. |
| **Wrong electrical standard.** | On a TP-Link EX220, an RS232 adapter produced junk, and replies warned RS232 voltage levels can damage the SoC; the owner later confirmed the cable was the cause. | Use a 3.3 V TTL adapter. Never connect RS232-level signals to the board. |
| **Odd rate.** | None captured. | In the simulator, a sender 5% fast still decoded and 8% fast failed; 4% slow decoded and 6.25% slow failed. The ideal receiver tolerates about ±5% (half a slot over the 9.5 slots to the stop-bit sample). `[Inference]` Real hardware tolerates less. [Garbled first part of UART boot output +3](https://forum.openwrt.org/t/garbled-first-part-of-uart-boot-output/132873) |

**Stop and re-triage if:** the screen is blank, every rung fails, or only one boot stage is garbled.

---

### Exit Check (Unassisted Problem & Transfer)

> [!question] Problem (unassisted)  
> A device's true line is 34 bytes. Your terminal at **115200** shows 57 junk characters. At **57600** it shows 39 junk characters with a few stray letters. Neither is readable. Which rate do you try next, and why not 9600?

> [!check]- Answer & Why  
> Try **38400**. Both counts exceed 34, so the terminal is too fast, so step *down*. Having seen 39 at 57600, the true rate is below 57600, and the next rung down is 38400. 9600 is not the next rung: it would be too slow and print too few characters. Observed: `tx=38400 rx=115200` → 57 chars, `rx=57600` → 39 chars, `rx=9600` → 8 chars, `rx=38400` → the clean 34-byte line.

> [!question] Transfer (novel case)  
> You read a published capture where the first-stage loader's text is readable at your terminal's rate, but the next stage's text is junk. Same wires, same terminal, no changes. Is the wiring at fault? What do you test next?

> [!check]- Answer & Why  
> **Not the wiring.** The same wire carried readable text earlier in the same boot, so the junk is specific to the second stage, which can use a different rate or frame. This is the Zedboard pattern in the boundary table. The test is the ladder (then 7E1), repeated *at the garbled stage*. If every rung fails, the cause is likely the loader's own clock setup, which is outside this unit's tools. In that Avnet thread the owner had already tried changing the UART clock without success, so treat the final cause as `[Unverified]`.

---

### Retention Anchors

**Decision triggers**

- Bytes arrive but nearly every character is junk → suspect timing first, then walk **115200 → 57600 → 38400 → 9600**.
- Nothing at all on the screen → not baud. Return to pins, GND and TX/RX swap.
- Mostly readable text with sparse junk → noise or cable, not baud.
- Readable on one rung but junk on typed input → check the frame (8N1 vs 7E1).
- Junk only at one boot stage → repeat the ladder at that stage.

**Invariants**

- UART has no clock wire, so receiver and sender must independently agree on the slot width.
- A wrong-rate receiver does not raise an error. It just returns *different bytes*, often ≥ 0x80.
- Ladder rungs differ by at least 50%, so each rung is either right or clearly wrong.
- The ideal tolerance is about ±5%, and real hardware tolerates less `[Inference]`.

**Common error traps**

- Re-soldering before changing a terminal setting.
- Treating a rate hint from an OS (such as `console=ttyS0,115200` in `/proc/cmdline`) as proof of the bootloader's rate. The kernel and loader are different stages.
- Assuming 7E1 works everywhere.
- Connecting an RS232-level cable to a 3.3 V board.
- Quitting early after one wrong rung instead of walking the ladder.
