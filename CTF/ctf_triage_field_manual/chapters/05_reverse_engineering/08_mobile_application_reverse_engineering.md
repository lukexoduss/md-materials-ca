This is a good checkpoint to update the SyllaBot memory with the topics covered this session before continuing.## Mobile Application Reverse Engineering

### Identification: Recognizing the Platform and Protection Layer

**Key Points**
- Mobile RE splits sharply by platform: Android challenges are typically Dalvik/ART bytecode (`.dex`) wrapped in an APK, often with native (`.so`) libraries doing the actual sensitive logic; iOS challenges are Mach-O ARM64 binaries inside an `.ipa`, frequently with Objective-C/Swift symbol metadata still present even in release builds.
- First move on any mobile artifact: identify the container format before opening anything else — `file` and `unzip -l` on an APK/IPA immediately reveal structure (DEX count, native libs present, asset layout) without needing a full toolchain.
- Signal for "logic is in Java/Kotlin bytecode, not native": `classes.dex` present with no unusual native libraries beyond standard framework ones — decompile directly, skip native analysis.
- Signal for "logic is in native code": `lib/<arch>/libXXX.so` present and referenced via `System.loadLibrary()` in the decompiled Java — this means standard binary RE techniques apply once you've located and extracted the correct architecture's `.so`.
- Signal for obfuscation/protection: ProGuard/R8-mangled class names (`a.a.a.b`), packed DEX, native-code root/emulator/Frida detection, or SSL pinning are common CTF additions layered on top of the actual logic challenge.

### Decision Tree: Mobile Triage Workflow

```mermaid
flowchart TD
    A[Mobile artifact received: .apk or .ipa] --> B{Platform?}
    B -->|APK| C[unzip -l, check classes.dex and lib/ folder]
    B -->|IPA| D[unzip -l, locate Mach-O binary and Info.plist]
    C --> E{Native .so present and loaded?}
    E -->|No| F[Decompile DEX to Java: jadx]
    E -->|Yes| G[Decompile DEX for Java glue code, extract .so for native RE]
    F --> H{Code readable or obfuscated?}
    H -->|Readable| I[Locate check/validate logic directly]
    H -->|Obfuscated ProGuard-style| J[Deobfuscate via structure/string tracing, not name reading]
    G --> K[Apply standard RE toolchain to .so: same as Anti-Debug/Pseudocode/Algorithm Recovery flows]
    D --> L{Binary encrypted/packed - FairPlay?}
    L -->|Yes, common for App Store binaries| M[Requires jailbroken device dump or decrypted sample]
    L -->|No, CTF-distributed unencrypted| N[Standard Mach-O disassembly: Ghidra/IDA/Hopper]
    I --> O[Solve logic, extract flag]
    J --> O
    K --> O
    N --> O
```

### Investigative Questions, In Order

1. **Is the artifact an APK or IPA, and does it contain native libraries alongside managed code?** This single check determines whether you need Java/Kotlin decompilation tools, native binary RE tools, or both in sequence.
2. **Is the DEX/Mach-O straightforwardly decompilable, or obfuscated/packed?** Attempt a direct decompile first (jadx for Android, Hopper/Ghidra for iOS) — many CTF mobile challenges use little to no real obfuscation, and assuming heavy protection wastes setup time.
3. **Where does the "interesting" logic live — is it entirely in managed code, entirely native, or split** (managed code collects input, passes to native for the actual check)? Trace `System.loadLibrary` and JNI method declarations (`native` keyword in Java, `Java_com_package_Class_method` naming convention in the `.so`) to find the handoff point.
4. **Are there runtime protections that will interfere with dynamic analysis** — root detection, Frida/Xposed detection, SSL pinning, anti-emulator checks? Identify these before attempting to run the app on an emulator or hook it, since they'll otherwise cause confusing silent failures.
5. **If native code is involved, does the standard binary-RE decision tree apply directly** (same identification/pseudocode/algorithm-recovery flow as desktop binaries, just cross-compiled for ARM)? In most cases yes — mobile-specific knowledge is about *getting to* the native code, not about analyzing it once you're there.

### Tool-and-Command Cheatsheet

**Android — Static Triage**
```bash
unzip -l app.apk                          # inspect structure without extracting
file app.apk                              # confirm it's a valid ZIP/APK

# Decompile Java/Kotlin from DEX to readable pseudo-Java
jadx -d output_dir app.apk
jadx-gui app.apk                          # GUI variant, easier cross-referencing

# Alternative: extract smali for lower-level bytecode reading
apktool d app.apk -o output_dir

# Locate native library architecture available
unzip -l app.apk | grep lib/
```

**Android — Manifest and Permissions Triage**
```bash
apktool d app.apk -o output_dir
cat output_dir/AndroidManifest.xml | grep -iE 'permission|activity|service'
```

**Android — Native Library Extraction and Analysis**
```bash
unzip app.apk -d extracted/
# pick correct architecture: arm64-v8a is most common for modern emulators/devices
file extracted/lib/arm64-v8a/libnative.so
# proceed with standard Ghidra/IDA/objdump workflow as in prior binary RE sessions
```

**Android — Dynamic Analysis**
```bash
# Frida for runtime hooking/instrumentation (bypass checks, dump decrypted data)
frida -U -f com.example.app -l hook_script.js --no-pause

# Common Frida hook pattern: bypass root/emulator detection
# Java.perform(function () {
#     var RootCheck = Java.use("com.example.app.RootCheck");
#     RootCheck.isRooted.implementation = function () { return false; };
# });

adb logcat | grep -i com.example.app     # runtime log inspection
adb shell pm list packages | grep example # confirm install
```

**Android — SSL Pinning Bypass (when network traffic analysis is needed)**
```bash
# Frida universal SSL pinning bypass script (widely available community scripts)
frida -U -f com.example.app -l ssl-pinning-bypass.js --no-pause
```

**iOS — Static Triage**
```bash
unzip -l app.ipa
unzip app.ipa -d extracted/
file extracted/Payload/App.app/App        # confirm Mach-O, check architecture

# Check for FairPlay encryption (App Store distributed binaries)
otool -l extracted/Payload/App.app/App | grep -A4 LC_ENCRYPTION_INFO
# cryptid 1 = encrypted (needs jailbroken dump), cryptid 0 = plaintext, analyze directly
```

**iOS — Decompilation and Analysis**
```bash
# Once confirmed unencrypted (cryptid 0), standard tools apply:
# Ghidra, IDA, or Hopper Disassembler for Mach-O ARM64
class-dump extracted/Payload/App.app/App   # extract Objective-C class/method signatures
```

**iOS — Dynamic Analysis (jailbroken device/simulator)**
```bash
frida -U -f com.example.app -l hook_script.js --no-pause
# objection for quick common bypasses without writing custom Frida scripts
objection -g com.example.app explore
```

### Common Red Herrings and Misdiagnosis Traps

- **Assuming obfuscated class names (`a.a.a.b`) mean the logic itself is complex.** ProGuard/R8 renames identifiers but doesn't meaningfully transform logic — the actual algorithm is often trivial once you trace execution flow regardless of naming.
- **Missing that the real check happens in native code while spending all your time on decompiled Java.** If the Java logic looks incomplete or suspiciously simple (just calls out to a JNI method and checks a boolean), the actual challenge is in the `.so` — pivot immediately rather than over-analyzing thin Java glue code.
- **Trying to statically decrypt a FairPlay-encrypted iOS binary.** `cryptid 1` binaries cannot be meaningfully analyzed without a runtime dump from a jailbroken device — recognize this early rather than attempting standard disassembly on encrypted sections.
- **Running dynamic analysis on an emulator without checking for anti-emulator detection first.** If the app silently exits or behaves differently on an Android emulator, check for `Build.FINGERPRINT`/`Build.MODEL` checks or similar before assuming your instrumentation setup is broken.
- **Extracting the wrong architecture's native library.** APKs commonly ship `armeabi-v7a`, `arm64-v8a`, and `x86_64` variants of the same library — analyzing the wrong one wastes time and can produce subtly different (or absent) logic depending on architecture-specific code paths.
- **Assuming SSL pinning failure means the app is broken, rather than recognizing it as an intentional obstacle.** If network traffic analysis is part of the challenge and HTTPS interception silently fails, pinning bypass (not a broken proxy setup) is almost always the actual blocker.
- **Ignoring assets/resources folders.** CTF flags or key material are sometimes hidden in APK assets (raw files, shared preferences defaults, or embedded databases) rather than in code at all — a quick resource inventory can shortcut extensive RE entirely.

### Getting Unstuck: Pivot Checklist

- **Switch from static to dynamic analysis (or vice versa) when one stalls.** If static decompilation is too obfuscated to read, running the app with Frida hooks on suspected functions and observing actual argument/return values sidesteps needing to fully understand the static logic.
- **Extract and analyze the native library independently, outside the APK/app context**, using the same standalone binary-RE toolchain (Ghidra, decompiler triage, algorithm recovery) covered in earlier desktop-binary sessions — mobile native code doesn't require fundamentally different techniques once isolated.
- **Use objection or Frida's built-in bypass scripts for common protections** (root detection, SSL pinning, jailbreak detection) rather than manually reverse-engineering each check — these are extremely common patterns with pre-built community bypasses.
- **Check for a corresponding non-obfuscated debug build or earlier APK version**, if challenge distribution allows, since debug builds often retain symbols and skip release-only obfuscation/protection steps.
- **If the JNI boundary is unclear, hook `System.loadLibrary` and JNI method calls dynamically** to observe exactly what data crosses from managed code to native code, rather than trying to trace it statically through obfuscated Java.
- **When stuck on iOS FairPlay encryption, check whether the CTF explicitly distributes an unencrypted binary** — competition organizers typically strip FairPlay for distributed challenge binaries specifically because full device-based decryption isn't a reasonable expectation for participants.
- **Fall back to broad resource/string inventory across the entire app package** (not just code) — `strings`, `grep -r`, and asset directory listing across the full extracted APK/IPA sometimes surfaces the flag or key material directly without any RE at all.

**Related Topics**
- Reverse Engineering — Decompiler-Assisted Pseudocode Triage (Java/native pseudocode reading applies directly)
- Reverse Engineering — Algorithm Recovery from Compiled Logic (once native `.so` logic is isolated)
- Reverse Engineering — Anti-Debug and Anti-Analysis Bypass (root/emulator/Frida detection is the mobile analog)
- Network — Traffic Analysis and SSL Interception (SSL pinning bypass as prerequisite)
- OSINT — Metadata Forensics (APK/IPA manifest and asset inventory overlaps with OSINT-style triage)