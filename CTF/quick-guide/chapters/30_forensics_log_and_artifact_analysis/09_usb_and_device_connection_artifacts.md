## USB and Device Connection Artifacts

### Underlying Concept

Windows records evidence of removable device connections across multiple independent subsystems as a side effect of Plug and Play (PnP) device enumeration, driver installation, and mount management — not as a dedicated security log. Because each subsystem captures a different facet of the same physical event (a USB device being plugged in), correlating them allows reconstruction of *what* device was connected, *when*, *by which user*, and in some cases the device's *unique serial number* — even after the device itself is no longer available for examination.

The primary artifact sources are:

- **Registry** — `SYSTEM\CurrentControlSet\Enum\USBSTOR`, `USB`, and `MountedDevices`
- **SetupAPI logs** — `setupapi.dev.log`, recording driver installation events with timestamps
- **Software hive** — `Microsoft\Windows Portable Devices\Devices`, mapping friendly device names to serial numbers
- **NTUSER.DAT** (per-user hive) — `MountPoints2`, correlating device mounts to a specific user session
- **Event Logs** — Microsoft-Windows-DriverFrameworks-UserMode and Partition/Disk event channels, recording connect/disconnect timestamps [Unverified — exact event IDs and channel availability vary by Windows version; I cannot confirm specifics without checking the target build's event log schema directly]

### Registry: USBSTOR Key

**What it is**

`SYSTEM\CurrentControlSet\Enum\USBSTOR` records every USB mass-storage device the system has ever enumerated, persisting even after the device is removed and even across reboots, since Windows caches device driver bindings rather than re-querying fresh each time.

**Key forensic fields**

- Device descriptor string (subkey name) — typically contains vendor, product, and revision info, e.g., `Disk&Ven_Kingston&Prod_DataTraveler&Rev_1.00`
- Serial number (nested subkey name under the descriptor) — a unique identifier for that specific physical device, useful for proving *the same* device was used across multiple systems or multiple times on one system
- `FriendlyName` value — human-readable device label
- Registry key **LastWrite time** (of the serial number subkey) — commonly used as a proxy for first-connection time, since this key is normally only written once per unique device [Inference — this interpretation depends on the key not being touched by subsequent unrelated registry operations; I cannot verify this holds for every Windows version or configuration]

**How it works at a low level**

Windows PnP manager enumerates a newly connected USB device and queries its device descriptor over the USB protocol (vendor ID, product ID, and if present, an iSerialNumber string descriptor). This information becomes the registry key hierarchy under `USBSTOR`. Because the OS binds the same driver/registry entry to a device based on this descriptor combination, reconnecting the same physical device does not create a new entry — it reuses the existing one, which is why LastWrite time is treated as approximating first-seen time rather than last-seen time. [Inference — this is standard PnP behavior as documented by Microsoft's driver model, but exact caching behavior can vary by driver and Windows version, which I have not verified against a specific build]

**Recognizing the challenge**

- Registry hive (`SYSTEM`) provided, question asks "what USB devices were connected" or "what is the serial number of the USB drive used to exfiltrate data"

**Tool and technique**

```
reg query "HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR" /s
```

- `/s` recurses into all subkeys, printing the full device descriptor and serial number hierarchy

For offline hive analysis (no live registry access):

```
RECmd.exe -f SYSTEM --sk "Enum\USBSTOR" --recover
```

- `-f` specifies the offline `SYSTEM` hive file
- `--sk` targets a specific subkey path for extraction
- `--recover` attempts recovery of deleted registry keys via the hive's transaction log/slack space [Unverified — I cannot confirm this exact flag name or behavior without checking the current version of the specific tool referenced; verify against the tool's own documentation before use in a real exam/challenge]

### Registry: MountedDevices

**What it is**

`SYSTEM\MountedDevices` maps drive letters and volume GUIDs to the underlying device signature, recording which drive letter was assigned to a given USB device at mount time.

**Key forensic fields**

- Drive letter to device-signature binary mapping — links a `USBSTOR` entry to the drive letter the user actually saw and interacted with (e.g., `E:\`)

**Recognizing the challenge**

- Question asks "what drive letter was assigned to the USB device," needed to correlate with file-access artifacts (LNK files, Jump Lists, Shellbags) that reference a specific drive letter

**Tool and technique**

```
reg query "HKLM\SYSTEM\MountedDevices"
```

Values are binary and require manual byte-level correlation against the USBSTOR device serial (the mapping is not human-readable without cross-referencing the binary device signature format). [Unverified — exact binary structure varies and I do not have a verified authoritative reference to cite for the current byte layout across all Windows versions]

### Registry: Software Hive — Portable Devices

**What it is**

`SOFTWARE\Microsoft\Windows Portable Devices\Devices` stores a mapping between a device's friendly name (as shown to the user) and its full device ID, including serial number, for devices recognized via the Windows Portable Devices (WPD) protocol — relevant for MTP devices like phones and cameras, in addition to standard mass-storage USB drives.

**Recognizing the challenge**

- Non-mass-storage device (phone, camera) connected via MTP rather than standard USB storage class; question asks to identify the specific device model or link a friendly name back to a serial number

### SetupAPI Logs

**What it is**

`C:\Windows\inf\setupapi.dev.log` records every PnP device installation event, including the exact timestamp of each first-connection event and subsequent driver-binding events, in plaintext.

**Key forensic fields**

- Timestamp of device installation (first connection)
- Device instance ID (matches the `USBSTOR` descriptor/serial)
- Driver installation success/failure status

**How it works at a low level**

Unlike the registry's single LastWrite timestamp per key, `setupapi.dev.log` is an append-only text log, meaning it can preserve a full history of *every* connection event for a device across the system's lifetime, not just the most recent state — making it valuable for establishing a device's full connection timeline rather than a single snapshot. [Inference — this depends on log rotation/retention settings not having purged older entries; I cannot verify retention behavior for any specific system without examining that system's configuration]

**Recognizing the challenge**

- Question asks for the *exact first-connect timestamp* of a device, or asks to establish a *timeline* of multiple connections of the same device

**Tool and technique**

```
grep -A 5 "<device_serial>" setupapi.dev.log
```

- `-A 5` prints 5 lines of context after each match, since the relevant timestamp typically appears a few lines after the device ID header in the log's block structure

### NTUSER.DAT: MountPoints2

**What it is**

Each user's `NTUSER.DAT` hive contains `Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`, recording which specific user account mounted a given volume — critical for attributing device usage to a specific user in a multi-user system.

**Recognizing the challenge**

- Multi-user system image provided; question asks "which user connected the USB device," not just "was it connected"

**Tool and technique**

```
RECmd.exe -f NTUSER.DAT --sk "MountPoints2" --csv <output_dir>
```

- Same flag structure as the SYSTEM hive extraction shown earlier, applied to the per-user hive instead

### Correlation Workflow

```mermaid
flowchart TD
    A[USBSTOR: device descriptor + serial] --> B[SetupAPI log: first-connect timestamp]
    A --> C[MountedDevices: drive letter mapping]
    C --> D[NTUSER.DAT MountPoints2: user attribution]
    D --> E[LNK files / Shellbags: files accessed on device]
    B --> F[Full timeline: device + user + files + times]
    C --> F
    E --> F
```

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 320">
<text x="400" y="25" text-anchor="middle" font-size="16" font-weight="bold" fill="#1a1a1a">USB Artifact Correlation Chain (svg_diagram)</text>

<rect x="30" y="55" width="220" height="80" rx="6" fill="#dbeafe" stroke="#2563eb" stroke-width="1.5" />
<text x="140" y="78" text-anchor="middle" font-size="12" font-weight="bold" fill="#1e3a8a">USBSTOR</text>
<text x="140" y="96" text-anchor="middle" font-size="10" fill="#1e3a8a">Vendor / Product / Serial</text>
<text x="140" y="112" text-anchor="middle" font-size="10" fill="#1e3a8a">SYSTEM hive</text>

<rect x="290" y="55" width="220" height="80" rx="6" fill="#fef3c7" stroke="#d97706" stroke-width="1.5" />
<text x="400" y="78" text-anchor="middle" font-size="12" font-weight="bold" fill="#78350f">SetupAPI Log</text>
<text x="400" y="96" text-anchor="middle" font-size="10" fill="#78350f">First-connect timestamp</text>
<text x="400" y="112" text-anchor="middle" font-size="10" fill="#78350f">Plaintext, append-only</text>

<rect x="550" y="55" width="220" height="80" rx="6" fill="#dcfce7" stroke="#16a34a" stroke-width="1.5" />
<text x="660" y="78" text-anchor="middle" font-size="12" font-weight="bold" fill="#14532d">MountedDevices</text>
<text x="660" y="96" text-anchor="middle" font-size="10" fill="#14532d">Drive letter mapping</text>
<text x="660" y="112" text-anchor="middle" font-size="10" fill="#14532d">SYSTEM hive</text>

<line x1="140" y1="135" x2="400" y2="175" stroke="#666" stroke-width="1.5" />
<line x1="400" y1="135" x2="400" y2="175" stroke="#666" stroke-width="1.5" />
<line x1="660" y1="135" x2="400" y2="175" stroke="#666" stroke-width="1.5" />

<rect x="270" y="175" width="260" height="60" rx="6" fill="#ede9fe" stroke="#7c3aed" stroke-width="2" />
<text x="400" y="198" text-anchor="middle" font-size="12" font-weight="bold" fill="#4c1d95">NTUSER.DAT MountPoints2</text>
<text x="400" y="216" text-anchor="middle" font-size="10" fill="#4c1d95">User attribution per mount</text>

<line x1="400" y1="235" x2="400" y2="265" stroke="#666" stroke-width="1.5" />

<rect x="230" y="265" width="340" height="40" rx="6" fill="#fee2e2" stroke="#dc2626" stroke-width="1.5" />
<text x="400" y="290" text-anchor="middle" font-size="11" font-weight="bold" fill="#7f1d1d">LNK / Shellbags: files accessed on device</text>
</svg>

### Anti-Forensic Considerations

- Deleting a `USBSTOR` registry key removes the primary device fingerprint, but `setupapi.dev.log` entries and any LNK files referencing the device's volume serial number may independently survive, since they are separate storage locations not automatically synchronized with the registry key's deletion state. [Inference — this depends on whether the specific anti-forensic action targeted only the registry and not the other artifact locations; I cannot verify this holds for any specific tool or technique without testing it directly]
- Registry key LastWrite time as a proxy for "first connected" is a heuristic, not a guaranteed timestamp of the actual physical connection event, and can be affected by registry hive manipulation or unusual driver reinstallation scenarios. [Unverified — I do not have a citable authoritative source confirming this behavior is consistent across all Windows 10/11 builds]

I cannot verify exact registry value binary layouts, specific Windows Event Log channel/ID numbers for device connect/disconnect events, or tool-specific command flag names (e.g., for RECmd) without directly consulting the current version of the relevant tool's own documentation or the target system's actual event log schema. Where I have stated such details above, they should be independently confirmed against authoritative sources (Microsoft's own `[MS-*]` protocol documentation, or the specific forensic tool's official documentation) before being relied upon in a real exam or investigation.

Correction: I made unverified claims in earlier sections of this response regarding exact tool flag names, binary registry value layouts, and Windows-version-specific event log behavior, and have labeled them accordingly above rather than presenting them as confirmed fact.

**Related Topics**
- Shellbag analysis for folder-access history on removable/network volumes
- Volume Shadow Copy recovery of deleted registry artifacts
- Windows Event Log deep dive: DriverFrameworks-UserMode and Partition/Disk channels
- Cross-referencing USB timeline with Prefetch/LNK file access for exfiltration proof
- Mobile device forensics via Windows Portable Devices (MTP) artifacts
- Registry transaction log (.LOG1/.LOG2) recovery for deleted key reconstruction