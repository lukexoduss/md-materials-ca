---
deck: Tech::CA-CTF::ctf_04_digital_forensics
tags: [weave, ch08]
status: draft
---

<!-- anki-mod: 1796868330 -->
<!-- anki-hash: d72911f6c8 -->
<!-- anki-id: 1796868330021 -->
<!-- status: approved -->
Q: [Ch08 / Console History] Why does a typed command show up in the console history buffer, but the command's printed output does not?  
A: History holds only submitted input lines. Program output is written only to the screen buffer.  
Extra: To recover what a tool printed (e.g. `whoami` results), you need the screen buffer, not the history.
---
<!-- anki-mod: 1796868330 -->
<!-- anki-hash: 86b177e925 -->
<!-- anki-id: 1796868330249 -->
<!-- status: approved -->
Q: [Ch08 / Console History] Contrast: which buffer would show you that an attacker's `net user` command succeeded, history or screen?  
A: The screen buffer, which holds typed lines plus output. History shows only that the line was submitted.  
Extra: Submitted is not the same as succeeded; only output evidence speaks to success.
---
<!-- anki-mod: 1796868330 -->
<!-- anki-hash: 4cd9369a27 -->
<!-- anki-id: 1796868330435 -->
<!-- status: approved -->
Q: [Ch08 / Strings-to-Process Mapping] Why can a strings hit from a still-running attacker process be labeled `FREE MEMORY`?  
A: The plugin maps addresses through processes found by walking the process list, so an unlinked process's pages have no owner to map to.  
Extra: `FREE MEMORY` can mean "freed" or "owner invisible to the list walk"; check with `psscan` before concluding.
---
<!-- anki-mod: 1796868330 -->
<!-- anki-hash: 8b14a32465 -->
<!-- anki-id: 1796868330575 -->
<!-- status: approved -->
Q: [Ch08 / Strings-to-Process Mapping] Why can text from a dead process still appear in a memory image?  
A: Freed pages keep their old bytes until something reuses them.  
Extra: This is why a `FREE MEMORY` hit can be real evidence, but it supports only "this text existed in RAM", not "this process or user produced it".
---
<!-- anki-mod: 1796868330 -->
<!-- anki-hash: aa2172fa44 -->
<!-- anki-id: 1796868330715 -->
<!-- status: approved -->
Q: [Ch08 / Empty Plugin Output] A console-history plugin returns nothing. What does that tell you?  
A: Only that the tool found nothing. It is a statement about the tool and image, not about what the user did.  
Extra: Possible causes include history already lost, the wrong conhost, a symbol mismatch, or paged-out data. Record the tool, version, and image hash with the result.
---
<!-- anki-mod: 1796868330 -->
<!-- anki-hash: 1dc5188817 -->
<!-- anki-id: 1796868330886 -->
<!-- status: approved -->
Q: [Ch08 / Strings Offsets] When does a raw `strings -t d` offset equal a physical address?  
A: Only for flat raw images, where file offset equals physical address.  
Extra: Crash dumps, hibernation files, and other containers add headers or remap runs, so the offset is no longer the address. Convert before feeding it to page-table mapping.
---
<!-- anki-mod: 1796868331 -->
<!-- anki-hash: b26f29c564 -->
<!-- anki-id: 1796868331031 -->
<!-- status: approved -->
Q: [Ch08 / Console History Limits] Name the three boundaries on what console history can prove, and why each limits a "what happened when" claim.  
A: Bounded per console, so the oldest entries are lost. Only the retained lines are visible. There is no wall-clock time in the published output.  
Extra: History is a sequence, not a timeline. Timing must come from other artifacts (see the timelines unit).
---
<!-- anki-mod: 1796868331 -->
<!-- anki-hash: 982bb219ab -->
<!-- anki-id: 1796868331170 -->
<!-- status: approved -->
Q: [Ch08 / Evidence Ledger] Why must every ledger row include a falsifying artifact and not just a supporting one?  
A: A claim is only testable if you've named what would disprove it. Otherwise the row is just an assertion.  
Extra: Each row also carries a status and a scope (image, tool, version), so a reader can see how far it holds.
---
<!-- anki-mod: 1796868331 -->
<!-- anki-hash: 7e632246bf -->
<!-- anki-id: 1796868331294 -->
<!-- status: approved -->
Q: [Ch08 / malfind Signature] Why does `malfind` flag both JIT engines and code injectors?  
A: Both need to write code at runtime, so both create private regions that are writable and executable.  
Extra: Protection flags can't separate them. Content (dump) and owner (what the host legitimately does) break the tie.
---
<!-- anki-mod: 1796868331 -->
<!-- anki-hash: f7b580e5fb -->
<!-- anki-id: 1796868331442 -->
<!-- status: approved -->
Q: [Ch08 / VAD Regions] Contrast: why is a private executable region more suspicious than a file-backed one?  
A: A file-backed executable region maps bytes that exist on disk and can be checked there. A private one holds bytes that came from nowhere on disk.  
Extra: Private plus writable plus executable is the signature `malfind` looks for, but it is a lead, not a verdict.
---
<!-- anki-mod: 1796868331 -->
<!-- anki-hash: c9076c87c6 -->
<!-- anki-id: 1796868331578 -->
<!-- status: approved -->
Q: [Ch08 / malfind Blind Spots] Why does `malfind` miss an injector that writes its code and then flips the region to read+execute?  
A: `malfind` keys on the writable-and-executable protection state at scan time, so a region no longer writable doesn't match.  
Extra: Absence of a hit means "not in this signature", never "no injection".
---
<!-- anki-mod: 1796868331 -->
<!-- anki-hash: 55cedf1119 -->
<!-- anki-id: 1796868331716 -->
<!-- status: approved -->
Q: [Ch08 / malfind Blind Spots] Why can a clean `malfind` result still miss injection into a hidden process?  
A: `malfind` inherits its coverage from the process walk (ch07.it03), so an unlinked process is never scanned.  
Extra: Run `psscan` against `pslist` first; any unlinked process needs separate triage.
---
<!-- anki-mod: 1796868331 -->
<!-- anki-hash: 17130a3844 -->
<!-- anki-id: 1796868331839 -->
<!-- status: approved -->
Q: [Ch08 / malfind Blind Spots] Why does a hit region that is not resident in the image limit your conclusion?  
A: Non-resident (paged-out) pages aren't in the capture, so `malfind` can't see their bytes, and any dump will be incomplete.  
Extra: Absence of content in the dump may mean the page wasn't captured, not that it held nothing.
---
<!-- anki-mod: 1796868331 -->
<!-- anki-hash: 633c64eb53 -->
<!-- anki-id: 1796868331999 -->
<!-- status: approved -->
Q: [Ch08 / malfind Interpretation] Why does "no MZ header" never clear a `malfind` hit?  
A: Injected code is often a shellcode stub or fragment rather than a whole PE, and headers may be absent or wiped.  
Extra: Check whether the bytes are coherent code, then use owner evidence.
---
<!-- anki-mod: 1796868332 -->
<!-- anki-hash: bde23186d9 -->
<!-- anki-id: 1796868332187 -->
<!-- status: approved -->
Q: [Ch08 / malfind Interpretation] Why does "MZ header present" not prove malice?  
A: Legitimate software also loads PE-like content into private executable memory, so the signature alone can't separate it from an injector.  
Extra: Check DOS-header coherence, then owner: does this host legitimately do this?
---
<!-- anki-mod: 1796868332 -->
<!-- anki-hash: c8ddead32c -->
<!-- anki-id: 1796868332372 -->
<!-- status: approved -->
Q: [Ch08 / malfind Triage] Transfer: `malfind` flags a private RWX region in a browser process. What are your first two moves?  
A: Dump and hash the region. Then check the owner question: does a browser legitimately JIT here, and does the process's parent, command line, and network activity agree?  
Extra: Don't name a malware family or time of injection; this plugin alone doesn't support either.
---
<!-- anki-mod: 1796868332 -->
<!-- anki-hash: e0225d62ff -->
<!-- anki-id: 1796868332564 -->
<!-- status: approved -->
Q: [Ch08 / malfind Triage] Why dump and hash a flagged region before writing any claim about it?  
A: Hashing fixes the exact bytes your claim refers to, so the claim is checkable and reproducible.  
Extra: Without a hash, "the injected code" is a moving target.
---
<!-- anki-mod: 1796868332 -->
<!-- anki-hash: 541799e5a2 -->
<!-- anki-id: 1796868332819 -->
<!-- status: approved -->
Q: [Ch08 / malfind Triage] After 20 minutes of staring at a dump with no recognizable structure, what should you do?  
A: Stop and re-triage using owner evidence: process, parent, command line, network.  
Extra: This guards against sunk cost; the whole unit has a 75-minute timebox.
---
<!-- anki-mod: 1796868333 -->
<!-- anki-hash: 7d8fc5407a -->
<!-- anki-id: 1796868333008 -->
<!-- status: approved -->
Q: [Ch08 / Spiral Link] The VAD on Windows corresponds to which Linux artifact from ch07.it01?  
A: The `maps` line, which is a per-process region record with address range and permissions.  
Extra: Same question both ways: what's mapped here, with what protections, backed by what?
---
<!-- anki-mod: 1796868333 -->
<!-- anki-hash: cf00bc7914 -->
<!-- anki-id: 1796868333200 -->
<!-- status: approved -->
Q: [Ch08 / File Extraction] A `dumpfiles` run returns a file. Why does that not prove you have the complete file?  
A: A cached page proves only that the page was in RAM. Pages never cached or paged out are missing from the dump.  
Extra: Hash it and count zero pages before writing "we have the file".
---
<!-- anki-mod: 1796868333 -->
<!-- anki-hash: 28abd5311a -->
<!-- anki-id: 1796868333343 -->
<!-- status: approved -->
Q: [Ch08 / File Extraction] What is the correct sequence before writing "we have the file", and why that order?  
A: `filescan` hit, then `dumpfiles`, then hash plus zero-page count, and only then the claim.  
Extra: A `filescan` hit shows a file object existed, not that its contents were captured.
---
<!-- anki-mod: 1796868333 -->
<!-- anki-hash: 1b387bd386 -->
<!-- anki-id: 1796868333476 -->
<!-- status: approved -->
Q: [Ch08 / File Extraction] Why shouldn't you treat a dumped `.img` as the disk bytes of an executable?  
A: It is the image section as mapped in memory, so its layout and contents can differ from the file on disk.  
Extra: Compare against disk only with a method that accounts for mapping, such as `pagediff`.
---
<!-- anki-mod: 1796868333 -->
<!-- anki-hash: c2572df877 -->
<!-- anki-id: 1796868333627 -->
<!-- status: approved -->
Q: [Ch08 / File Extraction] Why is counting zero pages as "holes" an error when you have no disk copy?  
A: Zero pages may be genuinely zero in the file or just uncached. Without a disk copy you can't tell which.  
Extra: With no disk copy, run a format integrity check and make a narrower claim.
---
<!-- anki-mod: 1796868333 -->
<!-- anki-hash: 9b575cc6d9 -->
<!-- anki-id: 1796868333778 -->
<!-- status: approved -->
Q: [Ch08 / Disk Cross-Checks] Disk copy available vs not: which comparison do you use in each case?  
A: Available: `pagediff` against the disk copy. Not available: a format integrity check, with a narrower claim.  
Extra: Memory and disk are copies taken at different moments, so differences need explaining, not assuming.
---
<!-- anki-mod: 1796868333 -->
<!-- anki-hash: acbf46bba9 -->
<!-- anki-id: 1796868333919 -->
<!-- status: approved -->
Q: [Ch08 / Registry in Memory] Why compare key and value with last-write time rather than hash a hive from memory against disk?  
A: A hive's bytes differ for many reasons, so a hash mismatch says nothing specific. The question is whether a particular key's value differs, and when it changed.  
Extra: Read the `Volatile` column too, since volatile keys exist only in memory and never match disk.
---
<!-- anki-mod: 1796868334 -->
<!-- anki-hash: 107a2e1de1 -->
<!-- anki-id: 1796868334053 -->
<!-- status: approved -->
Q: [Ch08 / Registry in Memory] A hive in memory differs from the disk copy. Why shouldn't you call it tampering yet?  
A: Unflushed changes may sit in transaction logs, and volatile keys never reach disk.  
Extra: Check logs and volatility first, then tampering is one explanation among several.
---
<!-- anki-mod: 1796868334 -->
<!-- anki-hash: acbbbc22a5 -->
<!-- anki-id: 1796868334197 -->
<!-- status: approved -->
Q: [Ch08 / Scoped Negatives] What must accompany "nothing was written to that file" for it to count as a result?  
A: Its scope: image hash, tool and version, and offset or region searched.  
Extra: Unscoped, it's an absence of evidence presented as evidence of absence.
---
<!-- anki-mod: 1796868334 -->
<!-- anki-hash: c6118de6f9 -->
<!-- anki-id: 1796868334340 -->
<!-- status: approved -->
Q: [Ch08 / Memory Timelines] Why read `windows.info` SystemTime before any other timeline step?  
A: Capture time is the one instant that bounds every row from above, since nothing later can appear in the image.  
Extra: Without it, no row can be bounded and you shouldn't publish a timeline.
---
<!-- anki-mod: 1796868334 -->
<!-- anki-hash: 857233c602 -->
<!-- anki-id: 1796868334472 -->
<!-- status: approved -->
Q: [Ch08 / Memory Timelines] Why does a process's creation time give the left edge for any socket it owns?  
A: A socket can't predate its owning process, so the owner's `CreateTime` is a lower bound.  
Extra: Creation times are kernel-written; the result is an interval (CreateTime to capture), not a point.
---
<!-- anki-mod: 1796868334 -->
<!-- anki-hash: d4c10f2b56 -->
<!-- anki-id: 1796868334637 -->
<!-- status: approved -->
Q: [Ch08 / Memory Timelines] Why is the left edge of your coverage "the earliest surviving record" rather than "when activity started"?  
A: Exited or freed objects leave no reliable live record, so earlier activity may simply have left no trace.  
Extra: Say "earliest surviving record" in the claim, not "start of activity".
---
<!-- anki-mod: 1796868335 -->
<!-- anki-hash: 85ad8fccb3 -->
<!-- anki-id: 1796868335507 -->
<!-- status: approved -->
Q: [Ch08 / Memory Timelines] A time string found in memory is weaker evidence than a `CreateTime`. Why?  
A: It only bounds when data could have entered memory, and it depends on the accuracy of whichever clock produced it, not the kernel's own.  
Extra: Treat it as a bound, not a timestamp of the activity.
---
<!-- anki-mod: 1796868335 -->
<!-- anki-hash: 5b0cf5461c -->
<!-- anki-id: 1796868335700 -->
<!-- status: approved -->
Q: [Ch08 / Memory Timelines] XP-era connection structures carry no timestamp. How does that change what you can claim?  
A: You can state only an interval (owner creation to capture), not a point in time.  
Extra: Read a plugin's OS support before interpreting its silence.
---
<!-- anki-mod: 1796868335 -->
<!-- anki-hash: 91a21d4056 -->
<!-- anki-id: 1796868335932 -->
<!-- status: approved -->
Q: [Ch08 / Memory Timelines] Transfer: a process was created at 10:02, capture time is 10:40, and `netscan` shows an established connection owned by it. What do you write?  
A: One sentence placing the connection between 10:02 and 10:40 guest-clock time, status inferred, with the supporting and falsifying artifacts named.  
Extra: Not "connected at 10:02": creation time is a lower bound, not the connection time. Clock skew still applies.
---
<!-- anki-mod: 1796868336 -->
<!-- anki-hash: 8e6ca534ce -->
<!-- anki-id: 1796868336111 -->
<!-- status: approved -->
Q: [Ch08 / Memory Timelines] You can't establish capture time within about 15 minutes. What do you check, and what do you not do?  
A: Check that the symbol table matches the kernel banner (ch07.it02), then try the Volatility 2 fallback. Do not publish a timeline if the anchor is still missing.  
Extra: Unanchored rows can't be bounded, so a timeline built on them would assert more than the evidence supports.
