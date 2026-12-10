## Finding UART Without Hardware

### Advance Organizer

**Where this sits:** Chapter 5 is the first hands-on way into a running device. In ch01.it02 (*The Embedded Attack Surface Map*) you sorted entry points into physical, network and update-channel groups and ranked them by access cost. A serial console on the board is the cheapest physical entry. This unit answers the first question that route raises: **which of the metal pads on this board is the serial port, and what voltage does it use?** A wrong answer can damage the board, so this comes before any wiring.

**Three new ideas (nothing else is assumed):**

| Term | Plain meaning |
| --- | --- |
| **UART** pin roles | A UART is a serial link built into most SoCs. It uses one wire per direction, with bits sent one after another. Four pads matter: **TX** (the board *sends* on it), **RX** (the board *listens* on it), **GND** (shared 0 V reference), **VCC** (the board's own power rail, not a data line). |
| **Voltage-level hazard** | A *logic level* is the voltage that means "1" (HIGH) versus "0" (LOW) on a wire. If your adapter drives HIGH at 5 V into a pin built for 3.3 V, you risk damaging that pin. |
| **Continuity test** | A multimeter mode that beeps when two points are joined by a near-zero-resistance path. **The board must be unpowered.** It tells you which pads are wired to ground, and which are wired to each other or to a component. |

**Path labels used throughout:** **[FREE]** needs only a browser and Python. **[REAL]** needs the device and a multimeter. No step has a real-only route.

**Source rule:** every artifact below is a public, archived write-up, not a live competition target.

> [!question] Entry Prediction  
> A four-pad header sits next to a flash chip on a router board. You measure it with a multimeter:
>
> - one pad beeps to a chip's ground pin (board off)
> - with the board on, one pad sits at a steady 3.3 V
> - one pad sits at a steady 0 V
> - one pad reads about 2.6 V, and the number keeps moving while the router boots
>
> Which pad is **TX**, and why does it not read a clean 3.3 V?
>
> > [!check]- Answer & Why  
> > The moving pad is TX. A transmitting line flips very quickly between HIGH (about 3.3 V) and LOW (about 0 V). A meter cannot follow that, so it shows a blended value between the two [Inference: the blending explanation is mine, the oscillating 2.63 V reading is from the source]. A power rail is held steady by the supply, so a steady 3.3 V pad is VCC. The 0 V pad is the leftover, RX, a line that is quiet because nothing is sending to the board.

### Concrete-to-Abstract Model

**Concrete case: TP-Link TL-WR841N, a cheap, popular router.** The Zero Day Initiative's 2019 teardown of the **v14** revision found a UART header labelled **J1** near the SPI flash chip. The designer labelled RX and TX, and a multimeter reading on Vcc showed 3.3 V (ZDI MindShaRE, 2019-09-03). A separate public v14 write-up (Julian Ozel Rose, GitHub) reports all four pads pre-labelled RX/TX/GND/VCC and confirms 3.3 V with a multimeter. A third public write-up (adamhlt, GitHub; revision not stated) covers a board with **unlabelled** pads. The README reports a four-pin connector, VCC about 3.3 V, one pad to ground, one pad at 0 V, and one pad oscillating around 2.63 V.

**Representational model:** the wiring relationship the pin roles imply, drawn from the device's viewpoint.

```mermaid
flowchart LR
  subgraph Target["Target board - header J1"]
    T_TX["TX"]
    T_RX["RX"]
    T_GND["GND"]
    T_VCC["VCC"]
  end
  subgraph Adapter["USB-serial adapter set to the target's level"]
    A_RX["RX"]
    A_TX["TX"]
    A_GND["GND"]
    A_VCC["VCC"]
  end
  T_TX -->|"boot text out"| A_RX
  A_TX -->|"keystrokes in"| T_RX
  T_GND --- A_GND
  T_VCC -.-|"leave unconnected"| A_VCC
```

**Abstract invariant:** pin names are written from the *device's* point of view, so the target's TX goes to the adapter's RX. A voltage only means something relative to a shared reference, so GND is joined. VCC is the target's own supply, so you do not join it (the adapter has its own USB power). Both sides must agree on what HIGH means, so the adapter's logic level has to equal the target's rail.

| Pad | Unpowered test | Powered, idle | Powered, during boot |
| --- | --- | --- | --- |
| GND | beeps to a known ground | not applicable | not applicable |
| VCC | no beep | steady rail (3.3 V here) | steady |
| TX | no beep | not reliable | reading moves |
| RX | no beep | steady, quiet | steady |

RX is identified by elimination. Its idle voltage varies by board, so do not use it as a fingerprint.

### Worked → Faded Practice + Misconception Repair

#### Worked example: the unlabelled board

**Artifact:** adamhlt/TL-WR841N README, section "Test potentiel series port" (public, archived). **Timebox for a novice:** [FREE] 20 min, [REAL] 45 min including opening the case.

**Step 1: Spot the candidate.**

- *Trigger:* a four-pin connector sitting beside the SoC and flash. The author's own reasoning: a four-pin header could be UART or another serial port.
- *Rejected:* the two 8-pin chips. They look like flash or EEPROM (memory chips), not a console.
- *Why:* four pads match four UART roles, and eight-pin chips are storage.
- **[FREE]** Find a teardown photo of your exact model and revision. ZDI notes the router has several hardware iterations, and OpenWrt support differs between them. A pinout from another revision may not carry over.
- **[REAL]** Read the revision label on the board or case.

**Step 2: Pin the voltage before anything else.** OpenWrt's serial-console page warns that very few devices use classic RS-232 levels (±12 V). Most use TTL levels, usually 3.3 V and sometimes 5 V. A standard serial or USB-to-serial cable can fry the board, so you need a USB-TTL adapter instead.

- *Rejected:* "any serial cable will do."
- *Why:* the cable's HIGH level must match the pin's rating.

**Step 3: Find GND first, powered off.**

- **[REAL]** Set the meter to continuity. Touch one probe to a chip's ground pin (the author used one) and the other to each pad. The one that beeps is GND. Alternative [Unverified for your board]: the outer sleeve of the DC power jack, if the adapter's polarity marking confirms it is the negative side.
- **[FREE]** Take the pad order from the README (VCC, GND, RX, TX, left to right in its photos).

**Step 4: Read the other pads, powered on.**

- **[REAL]** Probe the three non-ground pads against GND while the router boots. Do not let the probe tip bridge two adjacent pads.
- **[FREE]** Run the script below on the author's recorded readings.

> **Environment for the run:** Python 3.12.3 on an Ubuntu 24.04 container, standard library only, no packages to install. `python3` on Debian 12 or Kali should behave the same [Unverified on Debian].

```python
#!/usr/bin/env python3
"""uart_pin_triage.py - classify the pads of a 4-pad header from multimeter notes."""
import sys

# Observations transcribed from adamhlt/TL-WR841N README.
# cont_gnd: beeps against a known chip ground (board unpowered)
# volts:    DC reading vs ground (board powered, idle); None = not reported
# swings:   reading moves/oscillates while the board boots
PADS = {
    1: dict(cont_gnd=False, volts=3.3,  swings=False),
    2: dict(cont_gnd=True,  volts=None, swings=False),
    3: dict(cont_gnd=False, volts=0.0,  swings=False),
    4: dict(cont_gnd=False, volts=2.63, swings=True),
}

def naive(pads):
    """Voltage-only rule: any pad reading >= 2.5 V is a power pad."""
    power = [n for n, p in pads.items() if (p["volts"] or 0) >= 2.5]
    print("naive  : power-like pads =", power)
    if len(power) > 1:
        print("naive  : CONTRADICTION - %d supply pads on a 4-pad UART header" % len(power))

def triage(pads):
    roles = {n: "GND" for n, p in pads.items() if p["cont_gnd"]}
    for n, p in pads.items():
        if n not in roles and p["swings"]:
            roles[n] = "TX (target transmits)"
    rail = [n for n, p in pads.items()
            if n not in roles and (p["volts"] or 0) >= 2.9]
    if len(rail) == 1:
        roles[rail[0]] = "VCC (do NOT wire to adapter)"
    elif len(rail) > 1:
        print("triage : AMBIGUOUS rail pads", rail); return roles, None
    for n in pads:
        roles.setdefault(n, "RX (candidate: target listens)")
    v = pads[rail[0]]["volts"]
    level = min((1.8, 3.3, 5.0), key=lambda r: abs(r - v))
    return roles, level

if __name__ == "__main__":
    naive(PADS)
    roles, level = triage(PADS)
    for n in sorted(roles):
        print("triage : pad %d -> %s" % (n, roles[n]))
    print("triage : adapter logic level must be %.1f V" % level if level else "triage : level unknown")
```

```bash
python3 uart_pin_triage.py
```

Observed output:

```text
naive  : power-like pads = [1, 4]
naive  : CONTRADICTION - 2 supply pads on a 4-pad UART header
triage : pad 1 -> VCC (do NOT wire to adapter)
triage : pad 2 -> GND
triage : pad 3 -> RX (candidate: target listens)
triage : pad 4 -> TX (target transmits)
triage : adapter logic level must be 3.3 V
```

The "swings means TX" rule is a heuristic [Inference]. The README gives independent evidence for it.

**Step 5: Confirm with a captured log.**

- **[FREE]** The same README includes a logic-analyser capture taken just after power-up on those pads. Its decoder produced readable characters beginning about 0.31 s into the capture, spelling a U-Boot version banner. Readable bootloader text is the evidence that pad 4 is TX and the header is UART.
- **[REAL]** Confirming this live needs a logic analyser or the adapter, which is the next step of the chapter.

#### Procedure card

| Check | Timebox | Stop and re-triage if |
| --- | --- | --- |
| [FREE] find pinout for the exact revision | 20 min | no public pinout for your revision, or sources disagree on voltage. Switch to [REAL] and measure. |
| [REAL] continuity to ground, board off | 10 min | no pad beeps to ground, or two pads beep to each other. Recheck which pad is the real ground, and suspect a short. |
| [REAL] idle and boot voltages, board on | 15 min | any pad reads above about 3.6 V (5 V class, so choose your adapter level accordingly), or two pads sit at a steady rail, or a probe slips across pads. |

Only probe boards fed by an external low-voltage supply. Do not open devices with exposed mains wiring.

#### Misconception repair: "all embedded UART is RS-232 (5 V or 12 V), so any adapter works"

OpenWrt's documentation says very few devices have standard ±12 V ports. Most use TTL levels, mostly 3.3 V and sometimes 5 V, and a standard serial cable can fry the board. The three v14 and unlabelled-board write-ups above all measured 3.3 V. [openwrt](https://openwrt.org/docs/techref/hardware/port.serial)

**Failed path to recognise:** the hypothesis "the 2.63 V pad is a sagging power rail" is plausible, because it is close to 3.3 V. Evidence kills it on two counts. The reading *moves* during boot, while a supply rail does not. And a capture on that pad decodes into readable boot text, which a power rail cannot produce. A meter reading is not a logic level: on a fast-toggling line it shows a blend.

**The measurement is not the whole story.** In the ZDI teardown the team had only a 5 V cable, so they put a level shifter between it and the board. Output appeared, but typing did nothing. An oscilloscope showed the router's RX HIGH reaching only 1.52 V. Continuity testing near the header found a 1 kΩ pull-down resistor (R18) on RX. They then connected the 5 V signal straight to RX, accepting the risk of damaging the cheap board. That worked, but it is one board, so treat it as an accepted risk and not as evidence that it is safe [Unverified].

> [!question] Faded step  
> ZDI's lab has a 5 V USB-serial cable and a 3.3 V board whose Vcc pad measured 3.3 V. Choose what goes between the two, which of the four pins you wire, and which one you deliberately leave open.
>
> > [!check]- Answer & Why  
> > Use a level shifter so the cable's 5 V HIGH becomes 3.3 V before it reaches the board. ZDI used a BSS138-based shifter. Wire GND to GND, board TX to cable RX, and cable TX to board RX (the crossover). Leave VCC open, because the cable is already powered over USB and the board has its own supply. A 5 V HIGH on a 3.3 V pin is the voltage-level hazard from the entry prediction.

### Exit Check (Production & Transfer)

> [!question] Exit Check  
> **(a)** In two sentences, explain why GND must be joined between the board and the adapter while VCC must not be.
>
> **(b)** A wiki page for a device you own says its UART is "5 V". With the board powered, your meter reads a steady 3.3 V on the pad it labels Vcc. Which do you trust, what do you do next, and when do you stop?
>
> > [!check]- Answer & Why  
> > **(a)** A voltage only means something against a shared reference, so without joined grounds the adapter cannot tell HIGH from LOW. VCC is the board's own supply rail. Joining it to the adapter's separate supply serves no purpose, and the sources leave it unconnected to avoid damaging the board.
> >
> > **(b)** Trust your measurement on your board. ZDI notes this router line has several revisions, so a wiki page may describe a different one. Set your adapter or level shifter to 3.3 V. Then confirm with a second measurement, which is the idle and boot readings from the procedure card. Stop and re-triage if any pad reads above about 3.6 V, if two pads sit at a steady rail, or if you cannot decide within the 15-minute timebox. Treat "5 V" as unconfirmed [Unverified] until a measurement agrees.

### Retention Anchors

**Core primitives**

- UART pin roles are named from the device's side: TX out, RX in, GND reference, VCC supply.
- Logic level is the voltage that means HIGH. The adapter's HIGH must match the pad's rail.
- Continuity runs on an unpowered board and shows what is wired to ground or to which component.

**Causal edges**

- Moving reading during boot → data line (TX).
- Steady rail → VCC → never wired to the adapter.
- Wrong HIGH level into a pin → possible damage.
- Free path first → a pinout from the wrong revision costs time; the measurement catches it.

**Boundary conditions**

- RX is found by elimination, and its idle voltage varies by board.
- Public pinouts are per revision.
- A meter reading on a toggling line is a blend, not a logic level.
- The ZDI direct 5 V connection is one accepted risk, not a safe default.
- Next unit (ch05.it02) covers what must also match before the terminal shows readable text.

**Artifacts used:** ZDI MindShaRE, "Hardware Reversing with the TP-Link TL-WR841N Router" (2019-09-03); GitHub adamhlt/TL-WR841N README; GitHub JulianOzelRose/TL-WR841N-v14; OpenWrt techref "Serial Console" (port.serial).
