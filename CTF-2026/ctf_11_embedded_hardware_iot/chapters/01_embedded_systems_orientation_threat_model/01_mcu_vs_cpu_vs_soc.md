## MCU vs CPU vs SoC

### Advance Organizer

You get a device or its firmware (the software stored on the device's chips). Before choosing any tool, answer one question: **what kind of computer is this?** The answer decides whether you should expect an operating system and files, or one program running alone.

This is Unit 5/35, in orientation. It reuses your CTF 08 tools (`file`, `strings`, `binwalk -B`, objdump, static vs dynamic analysis) on hardware that is not an x86 PC.

**Terms used below**

| Term | Plain meaning |
| --- | --- |
| CPU | The part that executes instructions. It needs memory, storage and input/output (I/O) hardware to be a computer. |
| RAM / SRAM | Working memory, lost at power-off. SRAM is the kind often built into small chips. |
| Flash | Storage that survives power-off. |
| Peripheral | Hardware that talks to the outside world, such as a serial port, timer or network controller. |
| UART | A serial port that sends and receives one byte at a time. |
| Register (peripheral) | A small hardware slot you read or write to control a peripheral. |
| Kernel | The core of an operating system (OS). It controls hardware on behalf of programs. |
| MMU | Memory management unit: hardware that gives each program its own protected view of memory. |
| Bare-metal | The program runs directly on the chip, with no general-purpose OS under it. |
| Emulator | Software that imitates a chip, so you can run its firmware on your PC. |

> [!question] Entry Prediction  
> Two public training targets:
>
> - **A:** an RHme2 challenge named `avr_filesystem`, for an ATmega328P chip.
> - **B:** Damn Vulnerable Router Firmware (DVRF), for a Linksys E1550 router with a Broadcom BCM5358U chip.
>
> Which has a filesystem you could extract from the firmware: A, B, both or neither? Write down your answer and one reason.

> [!check]- Answer & Why  
> **B only.** B's firmware carries a Linux filesystem. A presents files, but they are part of one bare-metal program. The name `avr_filesystem` describes what the program does, not a separate structure that standard tools can unpack.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: lab setup

**Observed on:** Ubuntu 24.04.5, x86-64. This is Debian-derived, **not** Debian or Kali itself, because their package mirrors were unreachable while authoring. [Unverified] on Debian/Kali: output text may differ, especially with a different binwalk major version.

| Package | Version observed |
| --- | --- |
| `git` | 1:2.43.0-1ubuntu7.4 |
| `file` | 1:5.45-3build1 |
| `binutils` (provides `strings`) | 2.42-4ubuntu2.11 |
| `binutils-avr` | 2.26.20160125+Atmel3.7.0-2 |
| `binwalk` | 2.3.4+dfsg1-5 |
| `qemu-system-misc` | 1:8.2.2+ds-0ubuntu1.20 |
| `gcc` | 4:13.2.0-7ubuntu1 |
| `libc6-dev` | 2.39-0ubuntu8.12 |
| `strace` | 6.8-0ubuntu2 |

```bash
# Base: Debian-family (observed on Ubuntu 24.04)
sudo apt-get update
sudo apt-get install -y git file binutils binutils-avr binwalk qemu-system-misc gcc libc6-dev strace

mkdir ~/ctf11-u05 && cd ~/ctf11-u05
git clone https://github.com/Keysight/Rhme-2016.git      # retired 2016 challenge
git clone https://github.com/praetorian-inc/DVRF.git     # public training firmware
cp Rhme-2016/challenges/binaries/avr_filesystem/avr_filesystem.hex .
cp DVRF/Firmware/DVRF_v03.bin .
cp "DVRF/Pwnable Source/Intro/stack_bof_01.c" .
sha256sum avr_filesystem.hex DVRF_v03.bin
```

```text
8ec3e768d0109182eab0b4f8ba6543b5f27c7467d0f0a5041a452c5a57920cca  avr_filesystem.hex
1a3442c85f589f85b922a2b7b22c46d2e3844a3f729cc4ed432138c0f7abc046  DVRF_v03.bin
```

#### Worked Example 1: read the chip before the bytes

**Trigger:** you have a part number from a challenge description or a board photo.  
**Rejected first move:** running extraction tools immediately. A tool that finds nothing cannot tell you why.  
**Timebox:** 10 minutes. **Stop and re-triage if** you cannot match the marking to a datasheet or a reputable device database. Photograph it again, or check the other large chips.

**Target A, ATmega328P.** The maker lists 32 KB ISP Flash memory and 2 KB SRAM on this 8-bit chip. Program storage and working memory are inside it, and it has no MMU. This is a **microcontroller (MCU)**. Linux is not going to run here. [microchip](https://www.microchip.com/wwwproducts/en/atmega328p)

**Target B, BCM5358U.** A community hardware page for the E1550 lists 16 MB of flash and 64 MB of RAM, with a BCM5358U CPU. The main chip combines a MIPS 74K processor core with router peripherals. This is a **System-on-Chip (SoC)** of the kind that runs Linux. [dd-wrt](https://secure.dd-wrt.com/wiki/index.php/Linksys_E1550)

**Teardown photo, free path:** open the FCC's [internal photos of the E1550](https://fccid.io/Q87-E1550/Internal-Photos/Internal-Photos-1411212) (FCC ID Q87-E1550). Find the large processor chip and the separate memory chips. [Unverified] I have not checked that the markings are legible in that exhibit. If they are not, use the [device database entry](https://techinfodepot.shoutwiki.com/wiki/Linksys_E1550).

**Teardown, real procedure (optional, hardware you own, not performed here):**

1. Unplug the power.
2. Open the case.
3. Photograph both sides of the board under angled light.
4. Copy the markings from the largest chips.
5. Look up each part number.

#### Worked Example 2: check the prediction against the bytes

**Trigger:** you have a firmware file and a chip-based prediction.  
**Method:** `file`, then `strings`, then `binwalk -B`, your established order.  
**Rejected:** Ghidra first. Disassembly is slow, and you do not yet know what you are disassembling.  
**Timebox:** 15 minutes. **Stop and re-triage if** the file evidence contradicts the datasheet. Check that the file really belongs to that device.

RHme2 ships Intel HEX, a text encoding of bytes. Convert it to raw bytes first.

```bash
# Base: Debian-family (observed on Ubuntu 24.04)
# binutils-avr 2.26.20160125+Atmel3.7.0-2; file 1:5.45-3build1
avr-objcopy -I ihex -O binary avr_filesystem.hex fs.bin
file avr_filesystem.hex fs.bin DVRF_v03.bin
```

```text
avr_filesystem.hex: ASCII text, with CRLF line terminators
fs.bin:             data
DVRF_v03.bin:       data
```

`file` says `data` for **both** targets, so it does not separate them here.

```bash
# binwalk 2.3.4+dfsg1-5. grep keeps only the signature names.
binwalk -B DVRF_v03.bin 2>/dev/null | grep -oE 'TRX firmware header|gzip compressed data|original file name: "piggy"|Squashfs filesystem'
```

```text
TRX firmware header
gzip compressed data
original file name: "piggy"
Squashfs filesystem
```

```bash
binwalk -B fs.bin 2>/dev/null
```

```text
DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
```

Reading the evidence:

- `Squashfs filesystem` is a signature for a filesystem format used by Linux.
- `piggy` is a name the Linux build process uses for a compressed kernel image.
- The [DVRF README](https://github.com/praetorian-inc/DVRF) independently states a Linux 2.6 target.
- Target A has no signature hits at all.

#### Representational: who touches the hardware?

```mermaid
flowchart LR
  subgraph M["Bare-metal MCU: ATmega328P"]
    A["Firmware send routine"] -->|"store to address 0xC6"| B["UART data register"]
  end
  subgraph S["SoC running Linux"]
    C["User program"] -->|"write system call"| D["Kernel and driver"]
    D -->|"loads and stores"| E["Peripheral registers"]
  end
```

**Memory-mapped I/O (MMIO):** a peripheral register has a memory address. An ordinary load or store to that address operates the hardware.

**Syscall-mediated I/O:** a program asks the kernel to do the I/O through a **system call** (syscall), a controlled entry into the kernel.

#### See MMIO in the real MCU firmware

**Trigger:** MCU-class target and you want to find where it talks to the outside.  
**Rejected:** searching for `printf` or `write` symbols. This raw file has no symbol names.  
**Timebox:** 20 minutes with the datasheet open. **Stop and re-triage if** you cannot match any constant to a register address. Confirm the exact chip model.

AVR instructions differ from x86, but your categories still apply: `ldi` loads a constant, `movw` copies a register pair, `ld`/`st` read and write memory, and `breq` is a conditional jump like `jz`.

```bash
# binutils-avr 2.26.20160125+Atmel3.7.0-2
avr-objdump -D -b binary -m avr5 --start-address=0x392 --stop-address=0x3b0 fs.bin
```

```text
     392:	80 ec       	ldi	r24, 0xC0	; 192
     394:	90 e0       	ldi	r25, 0x00	; 0
     396:	fc 01       	movw	r30, r24
     398:	80 81       	ld	r24, Z
     39a:	88 2f       	mov	r24, r24
     39c:	90 e0       	ldi	r25, 0x00	; 0
     39e:	80 72       	andi	r24, 0x20	; 32
     3a0:	99 27       	eor	r25, r25
     3a2:	89 2b       	or	r24, r25
     3a4:	b1 f3       	breq	.-20     	;  0x392
     3a6:	86 ec       	ldi	r24, 0xC6	; 198
     3a8:	90 e0       	ldi	r25, 0x00	; 0
     3aa:	29 81       	ldd	r18, Y+1	; 0x01
     3ac:	fc 01       	movw	r30, r24
     3ae:	20 83       	st	Z, r18
```

(File header lines omitted.)

| Lines | Action | Why |
| --- | --- | --- |
| `392`–`398` | Put `0x00C0` in pointer `Z` (the pair `r30:r31`), then read it | `0xC0` is the UART status register `UCSR0A` |
| `39e`–`3a4` | Test bit `0x20`; loop while it is zero | Wait until the transmit register is empty |
| `3a6`–`3ae` | Point `Z` at `0x00C6`, then store one byte | `0xC6` is the UART data register `UDR0`, so this store sends the byte |

No kernel is asked. The firmware drives the hardware itself.

A tempting shortcut is to search for `sts 0x00C6` (a direct store to that address). On this file it finds **zero** matches, because the compiled code builds the address in registers first. Search for the constant, then follow the pointer.

#### See syscall I/O in a Linux program

This uses real DVRF source, **built for your x86 PC** to show the Linux I/O path. It is not the router's binary. The source contains a deliberate memory bug for later study; pass only the short harmless argument shown.

**Trigger:** a Linux program, and you want to see what it asks the kernel to do (dynamic analysis).  
**Rejected:** reading disassembly for hardware addresses, since the program asks the kernel instead.  
**Timebox:** 10 minutes. **Stop and re-triage if** it does not build or run. Check the compiler error before changing the source.

```bash
# gcc 4:13.2.0-7ubuntu1; strace 6.8-0ubuntu2. A pointer-type warning is expected.
gcc -include stdlib.h -Wno-error=incompatible-pointer-types -o stack_bof_01 stack_bof_01.c
strace -e trace=write -s 200 ./stack_bof_01 hello >/dev/null
```

```text
write(1, "Welcome to the first BoF exercise!\r\n\r\nYou entered hello \r\nTry Again\r\n", 69) = 69
+++ exited with 65 +++
```

The program hands 69 bytes to the kernel through `write` on file descriptor 1 (standard output). Here that output is discarded into `/dev/null`. The program never names a hardware register. Exit code 65 is the source's `return 0x41`, not a failure of `strace`.

#### Abstract: the invariant rule

> **Classify by what the chip and board can support, then confirm with the firmware.**

| Question | MCU-class | SoC-class (Linux-capable) |
| --- | --- | --- |
| Typical working memory | KB, on chip | MB or more, often a separate chip |
| MMU | Usually absent | Usually present |
| Typical software | One firmware image, bare-metal or with a small real-time OS (RTOS) | Kernel plus separate programs |
| Filesystem | Usually no Linux-style root filesystem | Usually present |
| Application I/O | Direct MMIO | Syscalls; the kernel does the MMIO |
| Next analysis move | Treat as one program: find reset code, strings, register accesses | Expect a kernel, a filesystem and ELF programs; plan to get at the files |
| Running it without the device | Emulate the whole chip, if the emulator models it | Run a program or the system under emulation; device-specific hardware may be missing |

An **RTOS** here means a small task scheduler built into the firmware itself.

---

### First-Principles Mechanism & Misconceptions

#### Why the three words differ

- A **general-purpose CPU**, as in your laptop, is built to run many unpredictable programs. It relies on an OS, an MMU, and memory and storage around it.
- An **MCU** puts a CPU core, flash, SRAM and peripherals on one chip for a dedicated job. Small memory favours one tailored program.
- An **SoC** integrates CPU core(s) and many device controllers on one chip. Linux-class SoCs typically add external RAM and flash.

The words overlap. Every MCU contains a CPU, and vendors may call an MCU an "SoC". For this course, **SoC-class means Linux-capable**, whatever the marketing says.

#### Boundary conditions

- **MMIO is not exclusive to MCUs.** SoC peripherals are commonly memory-mapped too. The difference is *who* normally touches them. A privileged Linux program may also map registers directly, if the kernel permits it.
- **No MMU does not strictly mean no Linux.** Special no-MMU Linux builds exist, usually on parts with far more memory than an ATmega328P.
- **An MCU can have a filesystem.** A firmware library can organise flash into files. That does not imply a Linux kernel or a Unix directory tree.
- **No binwalk hit is weak evidence by itself.** It may mean the tool did not recognise the data. The datasheet is the stronger evidence for target A.

#### Misconception: "A computer inside a device runs Linux like a server"

**The wrong hypothesis:** "The challenge is `avr_filesystem` and it lists Unix-style permissions. It runs Linux, so I should extract its root filesystem."

> [!question] Predict  
> You boot this firmware in an emulator. What would you expect to see if the hypothesis were true, and what if the file listing belongs to a single program?

> [!check]- Answer & Why  
> A Linux system would typically give signs of a kernel and a Linux userland (although a device can silence boot messages). A single program can go straight to its own banner and prompt. The run below does the latter, but the verdict rests on this **together with** the chip's memory limits.

**Free simulator path** (timebox 20 minutes). QEMU's `uno` machine imitates an Arduino Uno, which uses the ATmega328P. The request below is an example published in the challenge's own readme, not a solution.

**Stop and re-triage if** no banner appears within about 30 seconds, or no reply follows the request. Check the raw conversion and line ending. In this test, only `\r\n` produced a reply; `\n` alone and `\r` alone did not within the wait.

```bash
# qemu-system-misc 1:8.2.2+ds-0ubuntu1.20
(sleep 3; printf '96103df3b928d9edc5a103d690639c94628824f5#cat.txt\r\n'; sleep 6) \
| timeout 12 qemu-system-avr -M uno -bios fs.bin -nographic 2>&1 | tr -d '\r'
```

Observed (leading blank lines trimmed; the returned ASCII-art body and what follows are omitted):

```text
RHMeOS file API
Files in system:

drwxrwxr-x remote remote 4096 sep  1 .
drwxrwxr-x remote remote 4096 sep  1 ..
-r--r--r-- remote remote   87 sep 14 cat.txt
-r--r--r-- remote remote   47 sep 16 finances.csv
-r--r--r-- remote remote    3 sep 14 joke.txt
-rw------- root   root     37 jan  5 passwd
-rw------- root   root      8 jan  1 pepper

 Request?

>> 
 cat.txt:
```

**Refute** with static evidence:

```bash
strings fs.bin | grep -E 'RHMeOS|\.(txt|csv)$|^-r'
strings fs.bin | grep -ciE 'linux|busybox|/bin/|/etc/'
```

```text
cat.txt
-r--r--r-- remote remote   87 sep 14
finances.csv
-r--r--r-- remote remote   47 sep 16
joke.txt
-r--r--r-- remote remote    3 sep 14
-rw------- root   root     37 jan  5
-rw------- root   root      8 jan  1
RHMeOS file API
0
```

The file names and permission text are literal strings inside a 9,826-byte program image. The final `0` counts lines matching the Linux-related patterns. `binwalk -B` found no filesystem. The chip has 2 KB of SRAM.

**Repair:** "files", "permissions" and "OS" in a program's output are claims made by that program. Establish the platform from the hardware first. Here, analyse one firmware program that implements its own file-like service.

**Real-hardware path for target A** (optional, **not executed here**). Use an Arduino Nano or Uno with an ATmega328P that you own. Flashing replaces the program on it.

```bash
# Base: Debian/Kali. Packages: avrdude, picocom (versions and output not observed).
# Upload command from the RHme2 README; replace /dev/ttyUSB0 with your port.
avrdude -c arduino -p atmega328p -P /dev/ttyUSB0 -b115200 -u -V -U flash:w:avr_filesystem.hex
picocom -b 19200 /dev/ttyUSB0
```

The README notes that upload speed depends on the bootloader: stock Nano 57600, stock Uno 115200. [Inference] The serial speed of 19200 comes from the firmware's divider value of 51, assuming a 16 MHz clock. **Timebox:** 20 minutes. **Stop and re-triage if** upload fails to synchronise (check port, board and upload speed) or the terminal shows garbage (check serial speed and clock).

---

### Contrasting Cases

|  | ATmega328P (RHme2) | BCM5358U (E1550 / DVRF) | ESP32 (non-example for "SoC means Linux") |
| --- | --- | --- | --- |
| Label you may see | Microcontroller | Router SoC | "SoC" |
| Memory evidence | 2 KB SRAM | 64 MB RAM on the router | 520 KB SRAM on chip; external memory is possible |
| Typical software | Bare-metal program | Linux | FreeRTOS based when built with Espressif's framework |
| Files | Only what the program implements | Linux filesystem | Possible: Espressif's framework supports three file systems |
| Course class | **MCU** | **SoC** | **MCU** [esp32 datasheet en.pdf +2](https://www.espressif.com/sites/default/files/documentation/esp32_datasheet_en.pdf) |

ESP32 is the trap: it is called an SoC and can store files, yet you should not expect a Linux root filesystem. Treat it as MCU-class unless evidence shows otherwise.

A laptop's general-purpose CPU is a third contrast. The processor alone is not the whole computer you are analysing: the OS, memory and storage are part of the platform.

#### Faded example: you finish it

RHme2 `jumpy` is another challenge for the same Arduino-class hardware. **Timebox:** 10 minutes. **Stop and re-triage if** your results contradict the chip classification.

```bash
cp Rhme-2016/challenges/binaries/jumpy/jumpy.hex .
avr-objcopy -I ihex -O binary jumpy.hex jumpy.bin
stat -c %s jumpy.bin
binwalk -B jumpy.bin 2>/dev/null
strings jumpy.bin | grep -ciE 'linux|busybox|/bin/|/etc/'
(sleep 4) | timeout 5 qemu-system-avr -M uno -bios jumpy.bin -nographic 2>&1
```

> [!question] Complete the classification  
> Before running: predict the size limit, the binwalk result and what boots. After running: state the class, two supporting facts and your next analysis move.

> [!check]- Answer & Why  
> **Observed:** size `3402` bytes; binwalk prints only its table header; the pattern count is `0`; the emulator prints `Input:` and stays there until `timeout` ends it.
>
> **Class:** MCU. The decisive fact is the ATmega328P target. The small single image and direct application prompt agree with it. The empty binwalk table is supporting evidence only.
>
> **Next:** analyse it as one program. Use disassembly (static) and the emulator (dynamic). Do not spend time searching for a Linux root filesystem.

---

### Exit Check (Unassisted Production)

Close the notes. **Timebox:** 15 minutes. If you cannot justify an answer from a chip or file fact, revisit the invariant rule.

> [!question] 1. Mechanism recall  
> Explain how a byte reaches a UART from bare-metal AVR code, and how output leaves an ordinary Linux program.

> [!check]- Answer & Why  
> The AVR code checks a status register, then stores the byte to the UART data register's memory address. The Linux program makes a syscall such as `write`; the kernel and its driver perform the hardware access. The difference is who normally controls the registers, not whether registers can be memory-mapped.

> [!question] 2. Discrimination  
> "The datasheet says SoC, and the firmware stores files. Therefore it runs Linux." What is wrong?

> [!check]- Answer & Why  
> Neither fact is sufficient. "SoC" describes integration and is used loosely. Files can be managed by a bare-metal or RTOS program. ESP32 satisfies both statements without that implying Linux. Check memory, MMU, the documented software platform and the firmware evidence.

> [!question] 3. Novel transfer  
> A hypothetical board has a MediaTek MT7621AT, separate DDR3 RAM and flash chips, and a small STM32F103C8T6 beside the front-panel LEDs. Classify the computers and state what follows.

> [!check]- Answer & Why  
> There are **two** computers to classify. The MT7621AT with external memory is SoC-class: expect Linux and a filesystem, then confirm from the firmware. The STM32F103C8T6 is MCU-class (Cortex-M3, 64 KB flash, 20 KB SRAM, no MMU): expect its own small firmware. Do not assume the router's filesystem contains the MCU's program. [Inference] The MCU's role beside the LEDs is a guess from placement and needs confirmation.

> [!question] 4. Spiral link to CTF 08  
> For the AVR target, name one static and one dynamic action from this unit and what each established.

> [!check]- Answer & Why  
> **Static:** disassembly showed a wait on `0xC0` and a byte store to `0xC6`, establishing direct MMIO without running the code. **Dynamic:** QEMU showed the banner, listing and reply to a request, establishing runtime behaviour. Emulator behaviour does not prove every physical-board behaviour.

---

### Retention Anchors

**Primitives**

- **CPU:** executes instructions.
- **MCU:** CPU core, flash, SRAM and peripherals on one chip, for a dedicated program.
- **SoC:** highly integrated chip; in this course's classification, the Linux-capable kind.
- **MMIO:** hardware controlled by loads and stores to addresses.
- **Syscall I/O:** a program asks the kernel to do it.

**Causal edges**

- Part number → memory and MMU facts → platform prediction → firmware checks.
- KB-scale on-chip memory, no MMU → expect one tailored program → analyse code and register accesses.
- Linux-capable SoC → expect kernel and filesystem → analyse separate programs and their syscalls.
- Contradictory evidence → re-check the chip and that the file belongs to it.

**Refuted**

- "Every smart device runs Linux."
- "A file listing proves there is an extractable filesystem."
- "The label SoC proves Linux."
- "Only microcontrollers use memory-mapped registers."
- "No binwalk hit proves there is nothing there."

**One-line field check:** *Which chip, how much memory, MMU or not, and do the bytes agree?*

**Next:** ch01.it02, The Embedded Attack Surface Map.
