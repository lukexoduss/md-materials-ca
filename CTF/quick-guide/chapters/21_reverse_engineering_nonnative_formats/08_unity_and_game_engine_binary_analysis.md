## Reverse Engineering: Non-Native Formats — Unity and Game Engine Binaries (svg_diagram)

### Underlying Concept

Unity is a cross-platform game engine where game logic is primarily written in C#. Unity compiles this C# code using one of two distinct backends, and identifying which backend was used is the first decision point in analysis, since the two produce fundamentally different artifacts:

- **Mono backend** — C# compiles to standard **.NET/CIL (Common Intermediate Language) bytecode**, stored in `.dll` assemblies (commonly `Assembly-CSharp.dll` for the main game logic), executed by an embedded Mono runtime at play time. This is conceptually similar to the CPython, Lua, and DEX bytecode cases discussed in earlier topics: a managed intermediate representation retaining substantial structure.
- **IL2CPP backend** — Unity's ahead-of-time compilation pipeline that translates CIL to C++, which is then compiled to native machine code for the target platform. In this case, the original C# is not present as bytecode at all in the shipped build — the game ships as a native binary (e.g., `libil2cpp.so` on Android, or a native executable/library on other platforms) plus auxiliary metadata files.

[Unverified] I am describing this dual-backend architecture from general familiarity with Unity's publicly documented build pipeline, not from a document fetched live in this session. Exact current backend names, default settings per platform, and availability should be confirmed against Unity's current official documentation before being relied on precisely.

### What the Challenge Looks Like

- A Unity game build (desktop, Android APK, or WebGL) where the goal is to recover hardcoded logic — a validation check, a hidden flag string, or game-state logic controlling a win condition
- Mono-backend builds: the task resembles standard .NET/CIL reverse engineering, since `Assembly-CSharp.dll` is a normal CIL assembly
- IL2CPP-backend builds: the task resembles native binary reverse engineering (similar in kind to the ARM64/Mach-O topic discussed previously), but assisted by a separate metadata file that retains substantial naming and structure information despite the code itself being native

### How to Recognize the Backend in Use

- If the game's data folder (commonly named `<GameName>_Data/`) contains a `Managed/` subdirectory with `Assembly-CSharp.dll` and other `.dll` files readable as standard CIL assemblies — this indicates the Mono backend. [Unverified] I am describing this folder-naming convention from general familiarity with Unity's build output structure, not a live-fetched source in this session; exact folder names can vary by Unity version and platform and should be confirmed directly against the specific build in hand.
- If instead the data folder contains `il2cpp_data/` and the main logic is inside a native library (e.g., `libil2cpp.so` on Android, or a corresponding native binary on other platforms), accompanied by a file commonly referenced as `global-metadata.dat` — this indicates the IL2CPP backend. [Unverified] Same caveat: I am recalling this from general familiarity, not a fetched current document, and exact filenames/locations should be confirmed against the specific target.

### Primary Tools — Mono Backend (CIL Assemblies)

**dnSpy** (or its actively maintained forks, since the original dnSpy project's maintenance status has been publicly discussed as uncertain at various points) [Unverified] — I cannot confirm the current maintenance status of dnSpy or any specific fork without checking current repository activity directly.

A .NET assembly editor/decompiler supporting CIL disassembly, C#-level decompilation, and in most versions, live editing and debugging of the assembly.
```bash
dnSpy Assembly-CSharp.dll
```
[Unverified] I cannot confirm the exact current command-line invocation syntax or GUI workflow without checking a current version's documentation directly.

**ILSpy**
An open-source .NET decompiler producing C#-level reconstructed source from CIL, generally used similarly to dnSpy for read-focused analysis.
```bash
ilspycmd Assembly-CSharp.dll -o output_dir/
```
[Unverified] I cannot confirm current CLI flag names or current output behavior without checking current documentation.

This works because CIL, like Python/Lua/DEX bytecode discussed earlier, retains method signatures, a metadata token table (types, fields, methods), and — unless deliberately obfuscated — string constants directly recoverable from the assembly's metadata tables, per the general publicly documented structure of the ECMA-335 CIL specification. [Unverified] I am describing ECMA-335's general purpose from general familiarity, not a document fetched live in this session, and specific table names/structure should be confirmed against the actual specification before being relied on precisely.

### Primary Tools — IL2CPP Backend (Native + Metadata)

**Il2CppDumper**
A community tool that parses `global-metadata.dat` together with the native binary (`libil2cpp.so` or equivalent) to reconstruct method names, class structures, and — critically — to generate a **C# "stub" file** and a Ghidra/IDA analysis script that annotates the native binary's disassembly with the original method names recovered from metadata, even though the method *bodies* are native compiled code.

```bash
Il2CppDumper libil2cpp.so global-metadata.dat output_dir/
```
[Unverified] I cannot confirm this tool's exact current CLI syntax, current maintenance status, or current compatibility range across Unity/IL2CPP versions without checking its current repository directly.

This approach works, to the extent it does, because IL2CPP retains a separate metadata file specifically to support runtime reflection features that C# code may depend on (e.g., `typeof()`, attribute reflection) — meaning class/method/field names are not stripped from the shipped build even though the executable code itself is native, unlike a fully-stripped native binary with no such auxiliary file. [Inference] This is a reasoned consequence of IL2CPP's documented purpose (preserving C# reflection semantics in an ahead-of-time-compiled native target), not a claim I have independently tested against a live current build in this session. This should be treated as a single labeled inferential step, not chained further without additional confirmation.

After running such a tool, the native binary (e.g., `libil2cpp.so`) is loaded into Ghidra or IDA, and the generated script/symbol file is applied to annotate function addresses with their original C# method names, after which standard native disassembly/decompilation technique applies for reading the actual instruction logic — the same general native-binary analysis approach discussed in the earlier IPA/Mach-O topic, not a distinct decompilation technique specific to IL2CPP itself.

### Unity Asset and Scene Data

Separately from code analysis, Unity builds also ship serialized **asset bundles** (`.assets`, `.bundle` files) containing scene data, prefabs, textures, and serialized `MonoBehaviour` field values (which can include hardcoded strings or configuration values set in the Unity Editor rather than in code).

**AssetStudio** (or actively maintained forks) [Unverified] — I cannot confirm current maintenance status without checking current repository activity — is a community tool for extracting and viewing these serialized assets, including textures, text assets, and serialized object field values, which is relevant when a challenge hides the flag in asset data rather than in code logic.

[Unverified] I cannot confirm current supported Unity version ranges or exact current feature coverage for AssetStudio without checking current documentation.

### Why It Works at a Low Level

For the Mono backend, the reasoning is structurally identical to the earlier bytecode-format topics (Python, Lua, DEX): CIL retains an explicit metadata table structure (types, methods, fields, string literals) as part of the ECMA-335 specification's design, which decompilers parse directly rather than infer, allowing largely faithful reconstruction of method signatures and constant values even when full control-flow decompilation to original-looking C# has minor discrepancies. [Inference] This is presented as a single reasoned step based on the general design principle already discussed in earlier topics (structured intermediate formats support more faithful reconstruction than fully native code), not as a benchmarked measurement of ILSpy/dnSpy accuracy specifically, which I have not tested in this session.

For the IL2CPP backend, the situation is different in kind: the executable code itself is native ARM/x86 machine code with no bytecode intermediate present in the shipped build, so standard native disassembly technique (as discussed in the Mach-O/IPA topic) is what actually recovers instruction-level logic. What IL2CPP-specific tooling (`Il2CppDumper`) adds on top of that is *naming* — recovering which function corresponds to which original C# method — sourced from the separate metadata file, not a decompilation of the native code back to C# in the same sense as CIL decompilation. [Inference] I present this distinction as a reasoned consequence of the two backends' documented architectural difference, labeled individually rather than chained from the Mono-backend explanation above.

### Worked Example Pattern

1. Locate the game's data directory (commonly `<GameName>_Data/`) and check for `Managed/` (Mono) versus `il2cpp_data/` + `global-metadata.dat` (IL2CPP) [Unverified — exact folder naming should be confirmed against the specific build, not assumed universally applicable]
2. **If Mono:** open `Assembly-CSharp.dll` directly in dnSpy or ILSpy; search decompiled classes for relevant logic (e.g., a class/method referencing "flag," "check," "validate," or UI text strings seen in-game)
3. **If IL2CPP:** run `Il2CppDumper` (or a currently maintained equivalent — I cannot confirm which specific tool is currently the most maintained option without checking current repository activity) against the native library and metadata file to generate symbol names; load the native binary into Ghidra/IDA with the generated script applied; locate the relevant named method and perform standard native disassembly analysis
4. Check `.assets`/`.bundle` files with AssetStudio (or a current equivalent) if the target value may be stored as serialized data rather than embedded in code logic
5. Reimplement or directly extract the recovered validation logic/constant value to compute the expected input

### Key Points

- The Mono-versus-IL2CPP backend distinction is the first and most consequential identification step, since it determines whether the target is CIL bytecode (structurally similar to the earlier Python/Lua/DEX topics) or purely native code with auxiliary metadata (structurally similar to the earlier Mach-O/IPA topic) [Inference — reasoned from the documented architectural difference between the two backends, not independently benchmarked in this session]
- IL2CPP's `global-metadata.dat` file is what makes IL2CPP native binaries more tractable than a fully stripped native binary would be, since it preserves original naming even though the code itself is compiled native instructions [Inference — single labeled step, not chained further]
- Asset/scene data is a separate analysis surface from code logic and may hold the target value directly as serialized data rather than requiring any code-level reverse engineering at all
- I cannot verify current tool names' maintenance status, current Unity/IL2CPP version compatibility for any named tool, or exact current file/folder naming conventions without checking live sources in this session

**Related Topics**
- Reverse Engineering: CIL/.NET assembly analysis fundamentals (ECMA-335 structure) in depth
- Reverse Engineering: IL2CPP metadata format internals and symbol recovery workflows in depth
- Reverse Engineering: native ARM/x86 disassembly technique (cross-reference with the earlier Mach-O/IPA topic)
- Forensics: Unity serialized asset/scene format parsing for hidden data
- Miscellaneous: other cross-platform game engine formats (Godot `.pck`, Unreal Engine `.pak`) as a comparative category

Correction: This response contains numerous [Unverified] and [Inference]-labeled claims because I did not fetch any live document, tool repository, or current version release notes during this conversation to confirm folder-naming conventions, exact CLI syntax, current tool maintenance status, or exact ECMA-335/IL2CPP metadata field details. Per your stated preference, since parts of this output are unverified, treat the entire output as carrying that qualification rather than assuming any individual unlabeled sentence is independently confirmed.