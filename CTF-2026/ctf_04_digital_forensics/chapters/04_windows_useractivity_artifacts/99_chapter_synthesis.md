## Chapter 4 Synthesis: Windows User-Activity Artifacts

This chapter builds one chain: trust the hive, then place a device, then tie it to files and folders, then show what ran. Each artifact witnesses only its own trigger, so every conclusion has to say what it supports and what it leaves **unsupported**.

### Cross-Unit Mental Model Map

```mermaid
flowchart TD
  H["Unit 1 - Hive on disk: key = one timestamp, value = none. Dirty = seq1 not equal seq2, so replay logs on a copy first"]
  D["Unit 2 - Device evidence: USBSTOR (model + serial), setupapi (install time, local text), MountedDevices (letter, latest only)"]
  L["Drive letter = the bridge between device evidence and file evidence"]
  S["Unit 3 - Shell interaction: LNK, Jump List, ShellBag. Volume serial is not the USBSTOR serial"]
  E["Unit 4 - Execution: Prefetch, ShimCache, Amcache. Each witnesses only its trigger"]
  T["Three clocks: FILETIME UTC, local text, none. Convert before comparing"]
  C["Claim ladder: connected, then opened or browsed, then executed, then copied or read (unsupported without other evidence)"]
  G["Absence is scoped: unsupported, not refuted, until files, hives, settings and dates are named"]
  N["Next: ch05.it01 Browser Artifacts in SQLite"]

  H -->|"trustworthy hives feed"| D
  H -->|"NTUSER.DAT and UsrClass.dat hold ShellBags"| S
  H -->|"SYSTEM hive holds ShimCache, flushed at shutdown"| E
  D -->|"letter assignment"| L
  L -->|"ties LNK drive letter and type to a device"| S
  S -->|"a viewer or tool launch corroborates"| E
  T -.-> D
  T -.-> S
  T -.-> E
  D --> C
  S --> C
  E --> C
  C -->|"gaps in the ladder"| G
  G -->|"search scope plus next artifact source"| N
```

### Side-by-Side Discrimination Table

**Artifact-level contrast**

| Artifact | Answers | Clock | Does NOT show | If absent or odd |
| --- | --- | --- | --- | --- |
| Registry key time | A change happened under this key by then | FILETIME UTC | Which value changed, or who did it | A later rewrite moves it forward. It is a bound, not a date for each value. |
| Registry value | Stored data (serial, path, order) | None | When it was written | A dirty hive may show a stale tree. Replay first. |
| USBSTOR | Device model and serial (or a Windows-made ID) | Key time, UTC | Copying, or which files | A Windows-generated ID is not a hardware serial. |
| MountedDevices | Letter-to-device mapping | None | When the letter was assigned, or earlier letters | Keeps only the latest assignment. |
| setupapi log | First install time of the device | Local text | Later connections | Absence only covers the log files you searched. |
| LNK | Shell opened a target via a shortcut. Embeds path, volume type and serial, size, times | UTC, with a FAT local-time target stamp | Content was read or copied | Survives deletion of the target or removal of the device. A missing LNK is a scoped result. |
| Jump List | Per-application recent items, with a `DestList` index | Per entry | Same limit as LNK | Scoped by application, user and date. |
| ShellBag | A folder was browsed | Key time, UTC | Which files were opened | Scoped by which hive (`UsrClass.dat`, `NTUSER.DAT`) you read. |
| Prefetch | Launch count and last launch (Win7: one time) | Embedded time plus `.pf` file times | That a missing `.pf` means no run | `EnablePrefetcher` of 0 or 2, a full cap (128 on Win7), eviction or deletion all make absence unsupported. |
| ShimCache | Path plus the file's own mtime | The mtime, not the run time | Execution | In RAM until flushed at shutdown, so a crash may lose recent entries. |
| Amcache | Presence or inventory | Varies | Execution | On Win7 it exists only if patched. Absence there is meaningless. |

**Confusable pairs: when to use A vs B**

| Pair | Use A when | Use B when | Failure mode |
| --- | --- | --- | --- |
| USBSTOR serial vs volume serial | You identify the hardware | You match an LNK's volume (4 bytes, set at format) | Treating them as the same value. A mismatch can mean a different device or a reformat. Record it. |
| Key time vs setupapi section start | You need a bound on registry change | You need a first-install anchor | Reading a rewritten key time as first connection. |
| LNK vs ShellBag | You need a specific file | You need a browsed folder | Reading a ShellBag as a file open. |
| Prefetch vs ShimCache | You need launch count or last launch | You need path and file mtime | Reading the ShimCache time as when it ran. |
| Unsupported vs refuted | The check was limited (off, capped, dirty, unflushed) | The check was complete and covered the scope | Writing "never happened" from a limited check. |
| Replay vs raw read | The header is dirty | The header is clean (seq1 = seq2) | Reading the lagging primary file and getting a stale tree. |
| Local vs UTC | Reading setupapi or a FAT target time | Reading FILETIME | Calling an expected offset "tampering". |

### Interleaved Practice Set

> [!question]  
> **Problem 1 (time and trust).** You pull a `SYSTEM` hive and see a USBSTOR key last-written at 06:40 UTC. The setupapi log has a section for the same device starting at 14:35 local time. The machine is set to UTC+8. The hive header shows seq1 ≠ seq2.  
> (a) What must you do before relying on the hive? (b) Which time do you report as first install, and why? (c) Does the 06:40 key time tell you which value changed?

> [!check]- Answer & Why  
> (a) The header is dirty, so the primary file lags the write-ahead log. Replay the logs on a copy and read the result, not the raw file. *(it01)*  
> (b) Convert 14:35 local at UTC+8 to 06:35 UTC. The setupapi section start is your first-install anchor because later rewrites move key stamps forward but not the log's section start. *(it02)*  
> (c) No. A key has one timestamp and values have none, so 06:40 only bounds a change under that key. Here it is not earlier than the log, which is consistent. Two different files, key time and log time zone, agree, and that agreement is the evidence. The five-minute gap fits a later rewrite, but the key time alone cannot prove which. *(it01, it02)*

> [!question]  
> **Problem 2 (bridging evidence).** A Recent LNK points to `E:\Q3_payroll.xlsx`. It records a removable drive type and volume serial `A1B2-C3D4`, and the target's mtime reads 07:20 UTC. A directory listing of the FAT-formatted stick shows that file at 15:20. USBSTOR lists two devices. MountedDevices maps `E:` to one of them today.  
> (a) Is the 8-hour gap tampering? (b) Can you name the device from the volume serial in the LNK? (c) How far does the MountedDevices mapping get you? (d) What may you claim about the file?

> [!check]- Answer & Why  
> (a) No. FAT stores local time and the LNK stores UTC, so an offset matching the machine's UTC+8 is expected, not tampering. *(it03)*  
> (b) Not directly. The volume serial is set at format and is a different value from the USBSTOR hardware serial. The bridges are the drive letter and reading the stick's boot sector. A mismatch could mean a different device or a reformat, so record it without over-interpreting. *(it03)*  
> (c) Only partly. MountedDevices keeps just the latest letter assignment, so `E:` today may not be `E:` when the LNK was written. It is a lead, not proof. *(it02)*  
> (d) The Shell opened that file through a shortcut, and the removable drive type makes USBSTOR the right corroboration. LNK does not prove the content was read or copied, so exfiltration stays **unsupported**. *(it03)*

> [!question]  
> **Problem 3 (absence).** On a Win7 machine you find no `.pf` file for `tool.exe`. The Prefetch folder holds 128 files. The ShimCache lists `tool.exe` with a file mtime of last March. Amcache has no entry. A colleague writes "tool.exe never ran."  
> What can you actually say, and what would you check next?

> [!check]- Answer & Why  
> The statement is **unsupported**, not refuted, for four reasons:
>
> - **Prefetch cap:** a full 128-file cap means eviction could have removed the `.pf`. Check `EnablePrefetcher` too, since 0 or 2 also explains a missing file.
> - **ShimCache:** it records a compatibility check, possibly from an Explorer view. The time shown is the file's mtime, not a run time. It is not proof of execution either way.
> - **Amcache:** on Win7 it exists only if patched, so its absence says nothing.
> - **Dirty hive:** if the `SYSTEM` hive is dirty, replay the logs or flag the result as possibly stale.
>
> A defensible note scopes the absence: "no `.pf` in this folder, at this cap, with this setting." *(it04, it01)*

> [!question]  
> **Problem 4 (crash and contradiction).** A user pulled the power at 10:00. Prefetch shows `tool.exe` launched once at 09:50. The ShimCache in the `SYSTEM` hive has no `tool.exe` entry. An analyst concludes the Prefetch time is fake.  
> Is it? What explains the gap, and what would make you distrust the Prefetch time?

> [!check]- Answer & Why  
> Not necessarily. After a launch the prefetcher watches for about ten seconds and then writes the `.pf`, so it was on disk long before 10:00. ShimCache entries live in RAM and are flushed to the hive at shutdown, so with no clean shutdown it may lack recent entries. Its absence is unsupported, not refuted. Distrust the Prefetch time if the embedded last-run, the `.pf` creation time and the $SI/$FN timestamps disagree with each other. Also check whether the `SYSTEM` hive is dirty before reading it at all. *(it04, it01)*

### Novel Transfer Challenge

> [!question]  
> A manager says an employee copied design files to a USB stick. You find:
>
> - A Recent LNK for `D:\design_v7.dwg`. Its drive type is CD-ROM and its volume serial matches no known device.
> - ShellBags show the user browsed `D:\` in `UsrClass.dat`.
> - Prefetch shows a CAD viewer launched twice, last at 16:10.
> - The `SYSTEM` hive is dirty, and USBSTOR shows no device in the unreplayed copy.
>
> Which statements can you support, which are unsupported, and what would you do next?

> [!check]- Answer & Why  
> **Supported:**
>
> - The Shell interacted with `design_v7.dwg` on a volume the LNK typed as CD-ROM.
> - The folder `D:\` was browsed.
> - The CAD viewer launched twice, last at 16:10. This corroborates but does not prove that this viewer opened this file.
>
> **Unsupported:**
>
> - That a USB stick was used for this file. The LNK's drive type points to an optical volume, and USBSTOR would not record a CD-ROM anyway. The empty USBSTOR also comes from a dirty hive, so it is neither a refutation nor a confirmation. A different USB device could still exist elsewhere.
> - That the file was read, copied or exfiltrated. None of LNK, ShellBag or Prefetch shows content access or copying. Optical media and remote shares need their own evidence.
>
> **Next steps:**
>
> 1. Replay the `SYSTEM` hive logs on a copy and recheck USBSTOR, setupapi and ShimCache. Scope any remaining absence to the files and hives you searched.
> 2. Record the volume serial mismatch and check it against the disc if you have it. If the serial matches no known device after 10 minutes, stop and re-triage instead of forcing a match.
> 3. Convert all clocks to UTC (setupapi local text, FAT-style times, FILETIME) and build a single timeline.
> 4. Look at other evidence for any claim about copying, and carry the open question into ch05.it01 (browser artifacts).
>
> *(it01 replay and trust, it02 USBSTOR scope, it03 drive-type routing and boundaries, it04 trigger-only execution)*
