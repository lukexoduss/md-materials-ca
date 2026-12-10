---
deck: Tech::CA-CTF::ctf_12_misc_jails_esoteric
tags: [weave, ch00]
status: draft
---

<!-- anki-mod: 1796868550 -->
<!-- anki-hash: 3adbf14c61 -->
<!-- anki-id: 1796868550960 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Esoteric Recognition] A cipher flattens symbol frequencies. What does that do to top-share $p$, and how does that separate a cipher from an esolang?  
A: $p$ approaches $1/k$ (a uniform spread), whereas an esolang keeps $p$ high with small $k$.  
Extra: Flat frequencies suggest a cipher or compressed data, and skewed frequencies over a small alphabet suggest a sparse-command language.
---
<!-- anki-mod: 1796868551 -->
<!-- anki-hash: 91d620e4ce -->
<!-- anki-id: 1796868551086 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Esoteric Recognition] You get an unfamiliar-looking blob of symbols. Why is "it must be a cipher" an unsafe first conclusion?  
A: Unfamiliar syntax does not imply encryption. Esolangs look alien but are plain programs.  
Extra: In the worked case `base64 -d` rejected the input with exit 1 and six junk bytes, and the blob turned out to be a program, not an encoding.
---
<!-- anki-mod: 1796868551 -->
<!-- anki-hash: c04a529441 -->
<!-- anki-id: 1796868551221 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Esoteric Recognition] Why is "run it" the right move for a suspected Turing-complete esolang, rather than reading the source?  
A: Turing-completeness means anything can be hidden in the program, and nothing else about its output is promised, so the only reliable way to learn its result is to execute it.  
Extra: Reading an alien program without fluency is slow and error-prone, and an interpreter gives the answer directly.
---
<!-- anki-mod: 1796868551 -->
<!-- anki-hash: 476b01e27b -->
<!-- anki-id: 1796868551363 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Esoteric Recognition] What are the two cheap measurements, besides symbol statistics, that help you recognize a language family before you pick an interpreter?  
A: Distinct-symbol count $k$ and top-share $p$ are the two statistics. Delimiter balance (e.g. matched brackets) is the third structural check.  
Extra: All three take seconds to compute, and they turn "recognition" into a concrete lookup of which interpreter to try.
---
<!-- anki-mod: 1796868551 -->
<!-- anki-hash: 0a19be8abf -->
<!-- anki-id: 1796868551511 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Esoteric Recognition] Do you need to learn an esolang to solve a challenge written in it?  
A: No. Recognize the family, then run it in an existing interpreter.  
Extra: In the worked case, recognition plus an interpreter printed `Hello World!` in under 10 minutes without any language study.
---
<!-- anki-mod: 1796868551 -->
<!-- anki-hash: 4d8f0c89d0 -->
<!-- anki-id: 1796868551637 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Esoteric Recognition] Which two cases defeat the "small alphabet, high skew" cue, and what should that make you do with the cue?  
A: Malbolge-style noise defeats the small-alphabet cue, and single-byte XOR preserves skew, so it can mimic an esolang. Treat the cue as a strong hint, not proof.  
Extra: Always confirm with an actual interpreter run or decode attempt rather than trusting the statistics alone.
---
<!-- anki-mod: 1796868551 -->
<!-- anki-hash: 84c601deb1 -->
<!-- anki-id: 1796868551768 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Jail Layers] A command fails with `SyntaxError` or `NameError` before anything executes. Which jail layer is responsible, and why?  
A: The language layer (restricted-eval).  
Extra: The interpreter rejected the input at parse, compile, or attribute-access time, so no process or syscall ever ran.
---
<!-- anki-mod: 1796868551 -->
<!-- anki-hash: fb1e764314 -->
<!-- anki-id: 1796868551887 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Jail Layers] A valid call hangs or the process dies with a syscall error. Which jail layer is the likely cause, and what does it enforce on?  
A: The seccomp (syscall/capability) layer, which enforces at syscall entry.  
Extra: The kernel filters by syscall number (sometimes arguments), regardless of path or uid.
---
<!-- anki-mod: 1796868552 -->
<!-- anki-hash: 10aa81fea9 -->
<!-- anki-id: 1796868552014 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Jail Layers] A command runs fine, but the files you expect are missing, wrong, or incomplete. Which jail layer does that point to?  
A: The filesystem layer (`chroot`).  
Extra: The syscall itself succeeded. `chroot` only remaps what a path resolves to.
---
<!-- anki-mod: 1796868552 -->
<!-- anki-hash: 5d4eb34202 -->
<!-- anki-id: 1796868552141 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Jail Layers] `chroot` vs `seccomp`: what does each actually act on?  
A: `chroot` changes how paths resolve and never blocks a syscall. `seccomp` filters syscalls and never inspects cwd or uid.  
Extra: Because they act on different things, one layer cannot explain a failure that belongs to the other.
---
<!-- anki-mod: 1796868552 -->
<!-- anki-hash: 12da5868d2 -->
<!-- anki-id: 1796868552266 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Jail Layers] Why can restricted-eval not be treated as a process-level filter like seccomp?  
A: There is no running process to filter yet. It acts at parse, compile, or attribute-access time.  
Extra: This is why its failures show up as errors before execution begins.
---
<!-- anki-mod: 1796868552 -->
<!-- anki-hash: f7c285ed35 -->
<!-- anki-id: 1796868552389 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Jail Layers] Inside a jail you see `getuid() == 0`. Why is concluding "I have full access" a trap?  
A: Root uid says nothing about the filesystem view or the syscall filter, which are separate layers.  
Extra: A uid-0 process inside a `chroot` plus seccomp can still be confined to a remapped tree and a restricted syscall set.
---
<!-- anki-mod: 1796868552 -->
<!-- anki-hash: ef0923ef98 -->
<!-- anki-id: 1796868552517 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Jail Layers] In the `boj` case, why was assuming a single layer explained the failure a mistake?  
A: Two layers were stacked, and both were true at once, so fixing the diagnosis for one still left the other blocking you.  
Extra: Check each layer's symptom independently instead of stopping at the first explanation that fits.
---
<!-- anki-mod: 1796868552 -->
<!-- anki-hash: fbfa4ae32e -->
<!-- anki-id: 1796868552635 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Jail Layers] You remember a CTF06/08 jail bypass and are tempted to apply it immediately. What should you do first?  
A: Identify which layer you are facing, since recognition comes before recall.  
Extra: A remembered bypass is specific to one layer, and applying it to the wrong one wastes time and misleads diagnosis.
---
<!-- anki-mod: 1796868552 -->
<!-- anki-hash: e63745351e -->
<!-- anki-id: 1796868552765 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Jail Layers] Transfer: a jailed shell prints `Operation not permitted` on `mount`, yet `ls /` works and shows a tiny tree. Which layers are plausibly involved?  
A: Possibly two: a syscall/capability restriction explains the `mount` error, and a `chroot` explains the tiny tree.  
Extra: The mismatch between "some calls fail" and "paths look wrong" is the signature of stacked layers, so test each symptom separately.
---
<!-- anki-mod: 1796868552 -->
<!-- anki-hash: 8a442d47bb -->
<!-- anki-id: 1796868552890 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Hypothesis Elimination] What is a "hypothesis set," and what two properties must it have before you test it?  
A: A small, explicit list of the mechanisms still consistent with your observations. The entries must be mutually exclusive.  
Extra: Building it before testing it keeps the experiment choice tied to what you actually need to rule out.
---
<!-- anki-mod: 1796868553 -->
<!-- anki-hash: 3e4f040a46 -->
<!-- anki-id: 1796868553007 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Hypothesis Elimination] How should you choose between two candidate experiments when you cannot tell which is more likely to work?  
A: Pick the one whose worst branch leaves the fewest surviving hypotheses, and break ties on cost.  
Extra: Worst-branch elimination guarantees progress no matter which outcome you observe.
---
<!-- anki-mod: 1796868553 -->
<!-- anki-hash: 8adc7ebcf0 -->
<!-- anki-id: 1796868553144 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Hypothesis Elimination] Why is "pick the experiment most likely to solve the challenge" a flawed rule?  
A: It optimizes for a lucky success rather than for shrinking the hypothesis set in its worst outcome.  
Extra: A less direct experiment that cleanly cuts the set in every branch beats a likely-but-ambiguous one when it fails.
---
<!-- anki-mod: 1796868553 -->
<!-- anki-hash: a89609695f -->
<!-- anki-id: 1796868553298 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Hypothesis Elimination] Do you need entropy math to compare experiments' information gain?  
A: No. Count the survivors in each experiment's worst branch.  
Extra: Fewer survivors in the worst case means more information gained, and counting needs no formula.
---
<!-- anki-mod: 1796868553 -->
<!-- anki-hash: 3a92e3a330 -->
<!-- anki-id: 1796868553445 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Hypothesis Elimination] How should a challenge's category tag or banner ("Reversing," "calculator") be treated?  
A: As weak evidence that seeds one hypothesis, never as a settled answer.  
Extra: Tags are framing by the author and may be misleading, so they belong in the hypothesis set but cannot close it.
---
<!-- anki-mod: 1796868553 -->
<!-- anki-hash: 7c431c1f8b -->
<!-- anki-id: 1796868553586 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Hypothesis Elimination] Transfer: a "calculator" challenge could be restricted-eval, a seccomp'd binary, or an esolang interpreter. Name one experiment that splits this set well.  
A: Send a syntactically invalid expression and read the error type. A parse error points to restricted-eval, a crash or hang points to a binary, and an interpreter-style message points to an esolang.  
Extra: One cheap probe separates three hypotheses in every branch, so the worst branch leaves one survivor.
---
<!-- anki-mod: 1796868553 -->
<!-- anki-hash: e2d908d4f2 -->
<!-- anki-id: 1796868553707 -->
<!-- status: approved -->
Q: [CTF12 Ch0 / Cross-Concept] Esolang cues and jail-layer symptoms are both "strong hints, not proofs." What do they share that makes hypothesis elimination the right frame for both?  
A: Each observation is consistent with several mechanisms, so you must run a discriminating probe to separate them.  
Extra: Treat every cue as a hypothesis-seeding input and confirm with a cheap, worst-branch-minimizing test.
