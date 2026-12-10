## Independence and Corroboration of Evidence

> **Provenance note (read once).** Every fact about the case below (devices, paths, times) comes from NIST's published CFReDS Data Leakage Case scenario and answer key. The key states what the simulated user did, which is ground truth for the exercise, not something your tools will print. I did not run tools against the images while writing this unit. Each command block gives the exact command, the package, what to read, and an `Observed:` line for you to fill in. Nothing here is a captured output, and I will not invent one.

### Advance Organizer

**Where this fits.** You can already read single artifacts: LNK shortcut files, Jump Lists, ShellBags (ch04.it03), and email and sync-client stores (ch05.it02). You also know the ledger row: *claim, supporting artifact, falsifying artifact, status* (ch00.it04).

**The problem.** A report that says "the user copied the secret files" gets challenged with "how sure are you?" Many analysts answer by counting: "three artifacts agree." This unit replaces counting with a better question: **how many separate things had to go right (or wrong) for these artifacts to exist?**

**Setting.** The case is the NIST CFReDS Data Leakage Case. The scenario describes a Windows 7 Ultimate SP1 PC and a 4 GB exFAT USB drive called RM#1. It also describes a 4 GB FAT32 USB drive (RM#2) and a CD-R (RM#3), all imaged in E01 format, converted from VMDK. The key says that on 2023-03-23... [nist](https://cfreds-archive.nist.gov/data_leakage_case/data-leakage-case.html)

Correction on the date: the key places the activity on **2015-03-23**, and I use that date throughout. The key says RM#1 was connected at 14:31, a search for "secret" ran at 14:36, and confidential files were copied from RM#1 to \Desktop\S data on the PC at 14:39. It also lists an email from the informant's NIST address to the conspirator's address at 14:44 reading "Successfully secured." [scribd](https://www.scribd.com/document/518447859/leakage-answers)[nist](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)

**Environment and budget.** Kali rolling, packages `ewf-tools`, `sleuthkit`, `liblnk-utils`. Timebox: **60 minutes** for a novice.

**Stop and re-triage if** you finish grouping and no two artifacts for your claim are causally independent. Then the claim is single-source, so downgrade its status and go find a second recorder instead of polishing the first.

> [!question] Entry Prediction  
> Your ledger says "file X was opened at 14:39." Three artifacts agree: a LNK file in the user's Recent folder, a Jump List entry, and a second parse of the same LNK with a different tool. How many *independent* confirmations do you have? Commit to a number before opening the answer.
>
> > [!check]- Answer & Why  
> > **One at most.** The second parse reads the same bytes, so it is duplication. The Jump List entry is, on current understanding, written by the same Windows shell "recent document" mechanism that creates the LNK, so one user action produced both. Three artifacts, one source. Counting copies of a record tells you how many times it was copied, not how often it was witnessed.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: three witnesses and one rumor

Imagine three people say the bank was robbed at noon. You find all three heard it from the same neighbor. You have **one witness and two echoes**. If the neighbor misread the clock, all three are wrong together.

Now suppose a security camera, a till log, and the neighbor all agree. They are separate recorders, and a mistake in one does not automatically infect the others. That is **corroboration**.

#### Representational: group by causal source

Draw an arrow from each real-world **event** to the **recorder** (the system component that writes the artifact), then to the artifact.

```mermaid
flowchart LR
  E1["Event: user opens a file in Explorer"] --> R1["Shell recent-documents recorder"]
  R1 --> A1["LNK in Recent"]
  R1 --> A2["Jump List entry"]
  E2["Event: file is copied onto the PC"] --> R2["NTFS metadata recorder"]
  R2 --> A3["MFT record: born time of the copy"]
  E2 --> R3["NTFS change-journal recorder"]
  R3 --> A4["USN create record"]
  E3["Event: mail is sent"] --> R4["Mail client and mail server"]
  R4 --> A5["Sent Items stamp - PC clock"]
  R4 --> A6["Received header - server clock"]
```

#### Abstract: the invariant rule

> **Rule 1 (independence).** Two artifacts are *derived* if they come from the same recorder reacting to the same event. They count as **one**. They are *independent* if different recorders wrote them, so a bug, tamper, or loss in one need not touch the other.
>
> **Rule 2 (corroboration).** Corroboration = the number of independent recorders whose artifacts the claim *causes*. Report that number, not the artifact count.
>
> **Rule 3 (off-claim).** An independent artifact about a *different* event (the 14:44 email) corroborates a neighboring claim (someone was at the keyboard), not the claim in your row.

### First-Principles Mechanism & Misconceptions

**Why the shell pair is one source.** When a person opens a document through Explorer or an Open dialog, Windows is told "this document was used," and the Recent shortcut and the Jump List are both consequences of that notification. [Inference: the exact internal call path is not something you can see in the image; what you can verify is that both artifacts appear together on file-open.] Until you can show a case where one exists without the other for the same action, treat them as one group.

**Same operation, different recorders.** The copy creates a new file. NTFS writes the new MFT record (born time) and, separately, a USN change-journal record. A timestamp-editing tool that works through user-mode APIs (established in ch03) alters the MFT time but does not rewrite the journal. So the two are different recorders, good insurance against *tampering with one structure*. They do not protect you if the operation itself was misidentified, because both would then be wrong together. State that limit in the ledger.

**Why disagreement is not automatically a lie.** Two clocks, two storage formats, and two meanings of "time" (born vs modified) all produce honest differences. The expected difference is:

$$
E = \text{zone offset} + |\delta| + \rho
$$

Here $\delta$ is the measured clock skew between the two clocks, and $\rho$ is the coarser of the two timestamp resolutions (FAT modified time is 2 seconds). A disagreement is a **real contradiction** only if the observed gap exceeds $E$.

> [!question] Misconception 1: "More artifacts always means stronger evidence."  
> **Predict:** An analyst lists seven artifacts for "user opened file X." Does that beat an analyst with two? Decide what you need to know first.
>
> > [!check]- Answer & Why  
> > **Refute:** Seven artifacts from one recorder are one witness repeated seven times. Two artifacts from different recorders beat them.  
> > **Repair:** Before counting, tag each artifact with its recorder. The failed path in this unit is "three artifacts agree so it is certain." It dies the moment the recorder column shows one entry.

> [!question] Misconception 2: "A contradiction means one source is wrong."  
> **Predict:** The key's 14:44 email time and a mail-server header disagree by a few seconds. Which one is lying?
>
> > [!check]- Answer & Why  
> > **Refute:** Probably neither. They were written by different clocks, and a few seconds of mail transit delay is expected.  
> > **Repair:** Compute $E$ first. If the gap is within $E$, there is no contradiction. If it exceeds $E$, there are still more candidates than "one source is wrong": wrong event matched, wrong zone label, or tampering.

### Worked Example: one ledger row, grouped by cause

**Claim (one testable sentence):** *On 2015-03-23 at about 14:39, files from RM#1's `Secret Project Data` folder were copied to `\Desktop\S data` on the PC.*

**Commands.** Base image: Kali rolling.

```bash
sudo apt update && sudo apt install -y ewf-tools sleuthkit liblnk-utils
dpkg -s ewf-tools sleuthkit liblnk-utils | grep -E '^(Package|Version)'
# Observed: <record the three versions here>

ewfverify <your-downloaded-pc-image>.E01      # integrity witness first
# Observed: <acquisition hash vs verification hash: match / no match>

mkdir -p /mnt/ewf && ewfmount <your-downloaded-pc-image>.E01 /mnt/ewf
mmls /mnt/ewf/ewf1                            # prints MBR partition entries
# Observed: <NTFS partition START sector>

fls -r -o <START> /mnt/ewf/ewf1 | grep -i 'S data'
# Observed: <MFT entry numbers of the copied files>
```

**Decisions and rejected alternatives**

| Step | Why this | Rejected |
| --- | --- | --- |
| `ewfverify` first | Hash is the integrity witness for everything after | Starting analysis unverified |
| `fls` on the raw image | Reads metadata without mounting, so nothing is written | Mounting the NTFS volume (risk of altered state) |
| Look for the destination folder first | Cheapest discriminating artifact: either copies exist or they do not | Parsing every LNK on the system |

**The ledger, with a new "recorder" column**

| Artifact | Recorder | Supports claim? | Status |
| --- | --- | --- | --- |
| LNK in Recent, plus Jump List entry | Shell recent-documents | Only that a file was **opened**, not copied | observed (opened), inferred (copy) |
| Born time of the destination file (MFT) | NTFS metadata | Yes: new file created on the PC | observed once read |
| USN create record for the same name | NTFS journal | Yes, if journal covers 03-23 | observed or unsupported (journal wrapped) |
| Device first-connect for RM#1 (setupapi log) | Driver install log | Device was present before 14:39 | observed once read |

**Count.** LNK + Jump List = 1 group. MFT, USN, and setupapi are three more recorders, so up to **4 groups**. Only MFT and USN speak directly to the copy. The others support "opened" and "device present."

**Falsifier for the row:** a born time on the destination files *before* 03-23, or an RM#1 first-connect time *after* 14:39.

> [!question] Faded Step 1  
> A teammate adds the Sent-Items email "Successfully secured." as a fifth supporter of the copy claim. Do you accept it? Say what the email corroborates instead.
>
> > [!check]- Answer & Why  
> > **Reject it for this row.** It comes from a different recorder, but it is about a different event (Rule 3). It supports "the user was at the machine around 14:44," which is a useful neighbor claim and does not change the copy row's count.

### Resolving a contradiction with a measured skew

**Concrete setup (method, with ILLUSTRATIVE numbers).** You have one mail message with two stamps from two clocks: the Sent Items time from the PC's clock, $t_c$, and the Received header from the mail server's clock, $t_s$. The numbers below are **made up to show the arithmetic; they are not read from the image.** Replace them with what you observe.

1. Observed gap: $\Delta = t_s - t_c$. Illustratively, $t_c = 14{:}44{:}10$ and $t_s = 14{:}44{:}13$, so $\Delta = 3\text{ s}$.
2. Transit delay $d \ge 0$ is the time the message spent moving. Then $\Delta = \delta + d$, so **$\delta \le \Delta$**: the skew cannot exceed the gap.
3. Set $|\delta| \le 3\text{ s}$ as the measured bound. This is bounded, not exact.
4. A different gap between the same two clocks is a contradiction only if it exceeds $E = |\delta| + \rho$.

> [!question] Faded Step 2  
> Using the illustrative numbers, a second PC-clock event and server-clock event that *should* coincide differ by 40 minutes, with zone offset 0 and $\rho = 2\text{ s}$. Is that a contradiction?
>
> > [!check]- Answer & Why  
> > **Yes.** $E = 3 + 2 = 5\text{ s}$, and 40 minutes is far beyond it. Skew cannot explain it, so look for a wrong zone label, the wrong event pair, or tampering. [Check the zone first: the key does not state its time zone, and I treat the stamps as the scenario's own clock, which is [Unverified].]

> [!question] Faded Step 3  
> Same setup, but the gap is exactly 5 hours and $E \approx 5\text{ s}$ without the zone term. Which cause do you test first, and why?
>
> > [!check]- Answer & Why  
> > **Zone offset first.** A whole-hour gap is the signature of one side stored as local time and the other as UTC (the FAT-vs-NTFS storage difference you learned in ch00.it02), not of a drifting clock. Convert, recompute $E$, and only then ask whether a residual remains.

### Contrasting Cases

| Case | Artifacts | Verdict | Why |
| --- | --- | --- | --- |
| **A: derived pair** | LNK + Jump List for one open | 1 source | Same shell recorder, same event |
| **B: independent pair** | MFT born time + USN create for the copy | 2 recorders, 1 event | Different structures, different tamper paths; shared operation noted |
| **C: independent, off-claim** | Copy row + sent-email stamp | Independent, different claim | Corroborates presence, not the copy |
| **Non-example** | Same LNK read with two tools | 0 added | Duplication of one record |

For LNK files, `lnkinfo <file>.lnk` prints the target's timestamps. Read the zone label on each printed line and do not assume it. `Observed:` <record here>.

### Exit Check (Unassisted Production)

> [!question] 1. Mechanism recall  
> State Rule 1 in one sentence, and say why "three artifacts agree" fails it.
>
> > [!check]- Answer & Why  
> > Artifacts are derived if the same recorder wrote them for the same event, and independent only if one can fail without the other. "Three agree" fails because the three may be one recorder's output, so they share one failure.

> [!question] 2. Discrimination  
> Classify each pair as derived, independent on the same claim, or independent off-claim: (a) LNK + Jump List for the same open; (b) MFT born time + USN create for a copy; (c) USB first-connect log + the 14:44 email.
>
> > [!check]- Answer & Why  
> > (a) derived. (b) independent recorders for the same claim, with the shared NTFS operation caveat. (c) independent but off-claim: device presence and email send do not witness the same event.

> [!question] 3. Novel transfer  
> A destination file's modified time on the PC is 14:20, but the key says the copy happened at 14:39. Contradiction?
>
> > [!check]- Answer & Why  
> > **Not necessarily.** A copy keeps the source's modified time and gets a new born time (copy-vs-move semantics). Compare *born* time to 14:39. A modified time earlier than the copy is expected, and calling it a contradiction compares the wrong fields.

> [!question] 4. Spiral link (ch00.it04, ch04.it03, ch00.it02)  
> Add the two columns this unit introduced to the ledger row, and say what each one prevents.
>
> > [!check]- Answer & Why  
> > A **recorder** column prevents counting copies as witnesses (ch04.it03's LNK and Jump List land in one cell). An **expected-gap $E$** column (zone + skew + resolution, from ch00.it02) prevents calling an honest clock or format difference a contradiction. Both feed the ledger's status: observed, inferred, or unsupported.

### Retention Anchors

- **Primitives:** event → recorder → artifact; independent = can fail without the other; derived = same recorder, same event.
- **Causal edges:** the shell recorder yields LNK and Jump List together; NTFS yields the MFT time and the USN record; separate clocks yield separate stamps.
- **Counting rule:** report independent recorders per claim, not artifacts.
- **Contradiction rule:** real only when the gap exceeds $E = \text{zone offset} + |\delta| + \rho$.
- **Refuted:** "more artifacts always means stronger evidence" (copies aren't witnesses); "a contradiction means one source is wrong" (check the expected gap first).
- **Stop and re-triage:** no two causally independent artifacts for the claim after 60 minutes → downgrade the status and find a second recorder.
