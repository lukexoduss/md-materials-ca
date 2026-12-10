## External Device Evidence: USBSTOR, MountedDevices, setupapi

### Advance Organizer

**Where you are:** Chapter 4 (Windows User-Activity Artifacts), unit 2. The chapter goal is a defensible timeline for "what did the user exfiltrate, and when." This unit handles the first slice: **which removable device was attached, and when did the machine first see it?** It also covers what this evidence cannot tell you.

**Two refreshers:**

- **ch04.it01:** A registry hive (SYSTEM, SOFTWARE, NTUSER.DAT) is one on-disk file holding a tree of keys (folders) and values (named data). Every key carries a *last-write time*, a FILETIME stamped when something in that key last changed.
- **ch00.it04:** A finding is one testable sentence (the *claim*), the artifact that supports it, the artifact that would falsify it, and a status of observed, inferred, or unsupported.

**Three new terms:**

| Term | Plain meaning | Lives in | Time format |
| --- | --- | --- | --- |
| **USBSTOR device and serial records** | One registry key per device model, with a subkey named after the device's serial number | `SYSTEM` hive | FILETIME, UTC |
| **MountedDevices drive-letter mapping** | A registry list of "drive letter X: was assigned to this device or volume" | `SYSTEM` hive | none stored |
| **setupapi.dev.log** | A plain-text log of every driver installation, including the first time a new device was plugged in | `Windows/inf/` folder | local time, text |

**Artifact:** the NIST CFReDS Data Leakage Case PC image, a retired public training case. NIST's case document lists two SanDisk Cruzer Fit USB sticks with different serial numbers: 4C530012450531101593 (exFAT, label "Authorized USB") and 4C530012550531106501 (FAT32, label "IAMAN $_@"). Treat those as an answer key to check *after* your own run, never as a shortcut. [nist](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)

**Environment:** Kali rolling. **Timebox: 75 minutes** (15 extract hives and log, 20 USBSTOR, 10 MountedDevices, 15 setupapi and time conversion, 15 write the ledger). **Stop and re-triage if** the serial from one source does not exactly match the serial from another.

> [!question] Entry Prediction  
> A never-seen USB stick is plugged into a Windows machine. No file has been opened yet. (a) Will Windows leave one record of this, or several in different places? (b) Which of those records store a clock time, and are those times all in the same time zone?

> [!check]- Answer & Why  
> **Several records, in different time zones.** Windows must install a driver for unfamiliar hardware. That install writes a text log entry in **local time**, unlike the registry timestamps, which are stored in UTC. It also creates registry keys in the SYSTEM hive (FILETIME, UTC), and the volume manager records a drive letter, with no timestamp. Different writers mean different failure modes, so the sources can cross-check each other. It also means a naive comparison of times can be off by hours. [magnetforensics](https://magnetforensics.com/blog/artifact-profile-usb-devices)

### Concrete-to-Abstract Model

**Concrete case.** Your NIST answer key lists two sticks of the same make and model whose serials differ in only a few characters:

|  | Serial (from NIST case document) |
| --- | --- |
| Stick 1 | `4C530012450531101593` |
| Stick 2 | `4C530012550531106501` |

Compare serials as **whole strings**, never by their first characters. These two share a 8-character prefix and agree again in the middle.

**Structure.** The diagram shows what plugging in writes and what it does *not* write.

```mermaid
flowchart TD
  A["Device plugged in"] --> B["Windows enumerates device and reads its serial"]
  B --> C["Driver install"]
  C --> D["setupapi.dev.log section: text, LOCAL time"]
  B --> E["SYSTEM hive: Enum/USBSTOR/model/serial key, FILETIME UTC"]
  B --> F["SYSTEM hive: Enum/USB key for the bus-level record, FILETIME UTC"]
  B --> G["Volume mounted: MountedDevices letter mapping, no time"]
  H["User copies a file to the stick"] -.->|"no record in these three"| X["Not shown here"]
```

**Invariant.** These three artifacts record the **device's appearance to the operating system** (identity, letter, time of arrival). None of them records a file name, a byte count, or a direction of transfer.

Each time source gives either a **point** or a **bound**:

- The setupapi section start is a *point*: this install began then.
- A key's last-write time is an *upper bound* on first connection: the key existed by then, but anything later that touched the key could have moved the stamp.

**Why three sources for first-connect, and why not one registry timestamp?**

- A lone key stamp cannot tell "created at first connect" from "rewritten last week."
- The log is a different file with a different time zone, so agreement between log and registry is real evidence.
- The Enum/USB key is a different key but the *same hive*, so it is independent of the log, not of the hive. Say so in your ledger.

### Worked → Faded Practice + Misconception Repair

**Setup (Kali rolling).** All tools are free. Registry Explorer is a Windows-only GUI equivalent, not used here. I did not run these commands on your image. Capture your own output and record versions rather than trusting a number from this page.

```bash
# Kali rolling (Debian-based)
sudo apt install -y sleuthkit regripper python3
dpkg -s sleuthkit regripper | grep -E '^(Package|Version)'   # record both versions
regripper -l | grep -iE 'usbstor|mountdev|timezone|^usb'     # confirms plugin names on YOUR install
# if `regripper` is not on PATH: dpkg -L regripper | grep -i bin
sha256sum <image>   # integrity witness; compare with the hash NIST lists, if any
```

**Step 1: find the NTFS partition and extract files read-only** (decision: `icat` reads without mounting, so nothing can be written).

```bash
mmls <image>                                   # note the NTFS partition Start sector, decimal
fls -r -p -o START <image> | grep -iE 'config/SYSTEM(\.LOG[12]?)?$|inf/setupapi'
icat -o START <image> <inode-from-fls> > SYSTEM
icat -o START <image> <inode-from-fls> > setupapi.dev.log
```

- `fls` prints lines of the shape `r/r <inode>-128-<n>:<TAB><path>`, so you read the inode number from there.
- Copy any `SYSTEM.LOG*` files too. If the hive is dirty (ch04.it01), state that in the claim's scope.
- **Scope check:** also list rotated siblings with `fls ... | grep -i 'inf/setupapi'`. If `setupapi.dev.*.log` files exist, grep them all, or any absence you report is scoped only to the file you searched.

**Step 2: pick the right control set** (decision: an offline hive has no `CurrentControlSet`, because that name is a live alias that exists only on a running machine). Read `Select\Current`, a number such as 1, which tells you whether to read `ControlSet001` or `ControlSet002`.

**Step 3: USBSTOR.**

```bash
regripper -r SYSTEM -p usbstor
regripper -r SYSTEM -p usb
```

Record, per device: vendor and product strings, the serial subkey, and the key last-write time. The subkey name embeds the device's unique instance ID, which for many devices is its serial number. Expected per the NIST case document: both serials above, **[Unverified until your run]**. [csdn](https://blog.csdn.net/seng_/article/details/50948387)

One trap: Windows can generate its own serial for devices that report none, and those generated values are not unique hardware serials. If the instance ID's second character is `&`, treat it as Windows-made, and do not call it "the device's serial." [infosecwriteups](https://infosecwriteups.com/digital-forensics-windows-usb-artifacts-insider-threat-case-938c35a13b7e)

**Step 4: MountedDevices.** For a removable stick, the value's data is the device path stored as UTF-16LE (two bytes per character, low byte first). Pre-train the decoding with a self-test:

```bash
python3 -c "print('USBSTOR'.encode('utf-16le').hex(' '))"
# 55 00 53 00 42 00 53 00 54 00 4f 00 52 00
```

```bash
regripper -r SYSTEM -p mountdev2
```

Read each `\DosDevices\X:` value and find your serial inside it. Status: **observed** for "letter X was last mapped to this serial," never "X was in use on date D." The key keeps the *latest* assignment only, so a later device overwrites an earlier one.

**Step 5: setupapi, the independent first-connect point.**

```bash
grep -n -i -A1 '<serial-exactly-as-in-USBSTOR>' setupapi.dev.log | head -n 20
```

Look for a header shaped like `>>> [Device Install (...) - USBSTOR\Disk&Ven_...\<serial>&0]`, followed by `>>> Section start YYYY/MM/DD HH:MM:SS.mmm`. That shape is the format, not captured output. Take the **earliest** matching section start. Windows 7 and later use `C:\Windows\INF\setupapi.dev.log`. [magnetforensics](https://magnetforensics.com/blog/artifact-profile-usb-devices)

**Step 6: convert and cross-check.** Read `ControlSet00N\Control\TimeZoneInformation\ActiveTimeBias` (`regripper -p timezone`). Then $\text{UTC} = \text{local} + \text{ActiveTimeBias (minutes)}$. Convert FILETIME to UTC with a self-test whose answer is fixed by definition:

```bash
python3 -c "from datetime import datetime,timedelta as t; print(datetime(1601,1,1)+t(microseconds=116444736000000000//10))"
# 1970-01-01 00:00:00
```

**Agreement rule:** setupapi time (UTC) must be **≤** each key last-write. If it is later, the sources contradict each other, so stop and re-triage.

**Faded step.** *Hypothetical arithmetic drill, not from the image.* A log line says local time `2015-01-01 10:00:00` and `ActiveTimeBias` is `300`.

> [!question] Faded Step  
> What is the UTC time, and what is wrong with using the log time directly against a USBSTOR key stamp?

> [!check]- Answer & Why  
> $10{:}00 + 300\text{ min} = 15{:}00$ UTC. Using `10:00` as if it were UTC places the install five hours *earlier* than it happened and breaks the agreement rule in the wrong direction. The registry stamp is UTC and the log is local, so every comparison must convert first.

**Misconception repair.**

| Wrong belief | Evidence that kills it |
| --- | --- |
| **"A USB entry proves a file was transferred."** | Nothing in the three artifacts has a field for a file name, size, or direction. A key exists the moment the stick is enumerated, even if the user never opened the drive. |
| **"A device key's last-write is the last connection."** | Last-write marks when *something in that key* last changed, not a plug-in event. Treat it as a bound ([Inference]: later connections that change nothing in the key leave the stamp alone). Only the log gives per-install points. |

**Failed path, named.** *Hypothesis: "The user copied the project files to stick 2."* Test it against what you hold: no field in USBSTOR, MountedDevices, or setupapi can support or falsify it. A file-open or folder-browse record tied to that drive letter *would* bear on it, and that search belongs to ch04.it03. Until then the claim is **unsupported**, which is different from refuted.

**Ledger entries to write:**

| Claim | Supports | Falsifies | Status |
| --- | --- | --- | --- |
| Serial S was first connected no later than T (UTC) | setupapi section start (point), USBSTOR and Enum/USB key stamps (upper bounds) | Any source earlier than T; setupapi later than a key stamp | observed, if all three agree |
| As of the hive's state, letter X was last mapped to S | MountedDevices value contains S | A later write to the value (not detectable from the hive alone) | observed |
| User copied files to S | none in this unit | none runnable yet | unsupported |
| No match for S in `setupapi*.log` in `inf/` | grep over every file listed | a rotated or deleted log outside scope | scoped absence |

### Exit Check (Production & Transfer)

> [!question] Exit Check 1: Causal explanation  
> Explain why the key last-write time is an *upper bound* on first connection but not a record of first connection, and why setupapi supplies the missing piece.

> [!check]- Answer & Why  
> The key is created when the device is first enumerated, so its last-write is never earlier than that moment: first connect ≤ last-write. But any later change to the key moves the stamp forward and erases the creation time. setupapi writes a separate text section for each install, so its earliest section start is a point event, not a bound. Together they bracket the first connection, and the log's separate file and time zone make agreement meaningful.

> [!question] Exit Check 2: Novel application  
> In a different case, setupapi (converted to UTC) says serial S was first installed **exactly one hour later** than the USBSTOR key's last-write for the same S. List the likely causes and what you check, in order. What status does the first-connect claim get meanwhile?

> [!check]- Answer & Why  
> The agreement rule says the log time must be ≤ the key stamp, so this is a contradiction. An exact one-hour gap points first at the conversion: wrong `ActiveTimeBias`, a daylight-saving mismatch, or the wrong control set. Check the bias in the control set that `Select\Current` names, then check the other sets. Next, check that the grep hit is the *same serial string* and is the earliest hit across rotated logs, and consider a system clock change. Until it resolves, mark the claim **inferred** at best, and record the failed agreement.

### Retention Anchors

**Core primitives**

- USBSTOR gives device model plus serial (or a Windows-made ID); MountedDevices gives letter-to-device; setupapi gives install time.
- Three clocks: FILETIME UTC (hive keys), local text (setupapi), and none (MountedDevices).

**Causal edges**

- Enumeration → driver install → log section, key creation, and letter assignment.
- Later rewrites move key stamps forward; they do not move the log's section start.
- Different file, key, and time zone → agreement is evidence.

**Boundary conditions**

- Connection is not copying; the drive letter is the bridge to the next unit's artifacts.
- MountedDevices keeps only the latest letter assignment.
- A Windows-generated instance ID is not a hardware serial.
- Absence in the log is scoped to the files you searched.

**Next Steps:** ch04.it03 (File-Open and Folder-Browse Evidence) tests whether anything ties a file or folder to the drive letter you just mapped. That search is what can support or falsify the exfiltration claim you left **unsupported**.
