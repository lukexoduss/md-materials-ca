## Competing hypotheses and overturn conditions

### Advance Organizer

In ch01.it01 you learned to split a big question into sub-questions that each have an observable answer. This unit covers what to do with one sub-question once you have it.

The problem it solves is the first plausible guess. Most OSINT mistakes come from picking an answer early and then collecting only the things that agree with it. This unit gives you a three-step habit:

1. Write down at least two **competing hypotheses**. A hypothesis here is a possible answer that could turn out true.
2. Choose **diagnostic evidence**. This is an observation that would look different under different hypotheses. Evidence that fits every hypothesis does not help you choose.
3. Write the **overturn condition** for your leading hypothesis. This is the specific finding that would make you abandon it.

This unit has a limit. It does not teach how to pick which source to consult or how much time to spend per sub-question. Those come in ch01.it03. Here you only use the single timebox you already know from CTF 00.

> [!question] Entry Prediction  
> A teammate looks at a fresh container and says: "We're on Debian. `/etc/debian_version` exists, and `dpkg` calls itself a Debian program." Three files agree. Before reading on, predict: does a third agreeing file make the claim safer, and what single observation could still break it?
>
> > [!check]- Answer & Why  
> > Agreement among files that all come from the same packaging family adds little. Ubuntu, Kali and Debian all carry the same Debian-derived tools, so these files would exist under every hypothesis. The claim is only as safe as the best observation that would have looked different if it were false. You will see exactly this case with real output below.

---

### Intuition to Formalism (Concreteness Fading)

#### Concrete: a worked example you can reproduce in two minutes

**Question (answerable form):** "Which Linux distribution is this container?" The answer is a single name read from the system.

**Timebox:** 5 minutes. **Stop and re-triage if:** you are still reading package trivia after 5 minutes without having found a line where the system names itself.

**Environment, stated honestly.** The authoring sandbox was Ubuntu 24.04.5 LTS (kernel `Linux 6.18.44-fc-v1252`), not the Debian/Kali image the course uses. No package install was needed. `cat`, `ls` and `uname` are in coreutils, and `dpkg` 1.22.6 and `apt` 2.8.4 shipped with the image. Run the same commands in your Debian/Kali container and capture your own transcript. Your output will differ, and that difference is the point of the exercise. No outbound network access was available in the sandbox, so this example uses only local files.

```bash
# Base image: Ubuntu 24.04.5 LTS (authoring sandbox). Learners: Debian/Kali container.
cat /etc/os-release
cat /etc/debian_version
dpkg --version | head -1
apt --version
ls /etc/kali* 2>&1
cat /etc/apt/sources.list.d/* 2>/dev/null | head -8
```

Observed output (excerpt; the omitted lines are URLs and a logo name):

```text
PRETTY_NAME="Ubuntu 24.04.5 LTS"
ID=ubuntu
ID_LIKE=debian
VERSION_CODENAME=noble
trixie/sid
Debian 'dpkg' package management program version 1.22.6 (amd64).
apt 2.8.4 (amd64)
ls: cannot access '/etc/kali*': No such file or directory
## Ubuntu distribution repository
```

This is a representational table of the same facts. It shows which hypotheses each observation separates:

| Observation | H1: Debian | H2: Ubuntu | H3: Kali | Diagnostic? |
| --- | --- | --- | --- | --- |
| `/etc/debian_version` = `trixie/sid` | fits | fits (present here) | fits | No, fits all three |
| `dpkg` banner says "Debian" | fits | fits | fits | No, fits all three |
| `apt` present | fits | fits | fits | No, fits all three |
| `ID=ubuntu` in `/etc/os-release` | contradicts | fits | contradicts | **Yes** |
| apt sources header says "Ubuntu distribution repository" | contradicts | fits | contradicts | **Yes**, and from a different file |

**The decision.** The first three rows are consistent with Debian. They would be there under all three hypotheses, so they are not diagnostic. The `ID=` line is where the system declares its own identity, so it separates the hypotheses. The apt sources file backs it up from a different place.

**The failed path.** The wrong hypothesis was "Debian". It was supported by three observations and killed by one. The `ID=ubuntu` line is the evidence that kills it, and it corrects the misconception that more agreement equals proof.

**The overturn condition for "Ubuntu".** The claim would fail if `ID=` said `debian` while the apt sources named Debian mirrors. That would suggest someone had edited the identity line by hand. In that case you would stop and re-triage rather than choose a side.

Here is the same finding as a ledger row, using the format from ch00.it02:

| Claim | Source | Retrieval time | Capture artifact | Status |
| --- | --- | --- | --- | --- |
| This container is Ubuntu 24.04.5 LTS | local `/etc/os-release` and `/etc/apt/sources.list.d/*` | your `date -u` output | saved transcript | Confirmed |

#### Representational: the loop as a diagram

```mermaid
flowchart TD
  Q["Sub-question with observable answer"] --> H["List 2+ hypotheses"]
  H --> D["Pick observation that separates them (diagnostic evidence)"]
  D --> O["Write overturn condition for the leading hypothesis"]
  O --> C["Collect and capture"]
  C --> R{"Did the observation fit only one hypothesis?"}
  R -- "Yes" --> L["Lead hypothesis survives; ledger row"]
  R -- "No: fits several" --> D
  R -- "Overturn condition met" --> H
```

#### Abstract: the invariant

- A hypothesis is only worth keeping if some observation could contradict it.
- Evidence is diagnostic to the degree that its likelihood differs across hypotheses.
- Independent sources fail for different reasons. Files written by the same installer, or pages that copy each other, count as one source.

#### Faded example (you complete the steps)

You are asked: "Is this container's package manager from the Red Hat family?" You ran `apt --version` and it printed a version.

> [!question]  
> Step 1: What are your two hypotheses? Step 2: Is `apt --version` diagnostic?
>
> > [!check]- Answer & Why  
> > H1: Debian family, which uses `apt`. H2: Red Hat family, which uses `dnf`/`yum`/`rpm`. `apt` working fits H1 and is unlikely under H2, so here it is diagnostic. Diagnostic-ness depends on the hypotheses you wrote. In the Debian/Ubuntu/Kali case above, `apt` was useless. Here it separates the two.

> [!question]  
> Step 3: Write one overturn condition for H1.
>
> > [!check]- Answer & Why  
> > For example: "`/etc/os-release` has `ID_LIKE` containing `rhel` or `fedora`, and `dnf` or `rpm` is installed and `apt` is only a stub." An overturn condition is specific and observable, and names a source you can actually read.

---

### First-Principles Mechanism & Misconceptions

**Why the habit works.** You can only observe what exists in the world. Each observation has a likelihood under each hypothesis. If the likelihood is the same everywhere, the observation tells you nothing about which hypothesis is true. It only tells you the situation is not impossible. Writing the hypotheses and overturn condition first forces you to look for observations that could say "no" to your favorite.

**Boundary conditions.**

- Two hypotheses is the minimum. If you cannot think of a second, you do not yet understand the question.
- A hypothesis you cannot test inside the timebox is a [Speculation]. Label it and move on.
- Absence of evidence is weak. A missing `/etc/kali*` does not kill Kali, because you do not know that every Kali has such a file [Unverified].

**Misconception 1: "Collect support for the first plausible guess."**

> [!question]  
> Predict: you start with "it's Debian" and keep looking for Debian-looking files. What happens?
>
> > [!check]- Answer & Why  
> > **Predict:** you will find many, because every file on a Debian-family system looks Debian-ish. **Refute:** in the example, three Debian-looking files coexisted with a system that is Ubuntu. **Repair:** write H2 and H3 before opening any file, then open the file where the system states its own identity.

**Misconception 2: "More consistent evidence adds up to proof."**

> [!question]  
> Predict: does a fourth Debian-looking file make "Debian" more likely?
>
> > [!check]- Answer & Why  
> > Only if it would look different under Ubuntu or Kali. `dpkg`, `apt` and `/etc/debian_version` all derive from one packaging lineage, so they are one source of support, not three. **Repair:** count independent sources, meaning sources that would fail for different reasons, and prefer one that could have said "no".

---

### Contrasting Cases

The same habit applies to Philippine records. The cases below are method templates. `<TARGET_NAME>` stands for the consenting or fictional persona or business in your challenge. No outputs are shown because none were captured here. Record only what the live page shows, with a capture.

|  | Case A: Registered entity type | Case B: Same name, same entity? | Non-example: Hunting for confirmation |
| --- | --- | --- | --- |
| Question | Is `<TARGET_NAME>` a sole proprietorship, a corporation, or a cooperative? | Are two records with the same common Filipino name the same person? | "Show me that `<TARGET_NAME>` is a corporation." |
| Hypotheses | H1 sole proprietorship (DTI business-name registration); H2 corporation or partnership (SEC); H3 cooperative (CDA) | H1 same person; H2 two different people with a common name | Only H2, never tested |
| Separating observation | Which registry has a record whose registered name matches your target exactly | A second attribute that differs between the two candidates, such as a stated location or role, without copying sensitive details | None, because H1 and H3 were never looked up |
| Overturn condition | The DTI record shows an owner who is not your target | The second attribute contradicts across the two records | Cannot be written |
| Where it can go wrong | A near-match name on the wrong registry | Generic name overlap | Finds an SEC record by loose name and treats it as the answer |

**Registries, each tied to its question.** Use DTI for sole-proprietorship business names, SEC for corporations and partnerships, and CDA for cooperatives. For "did this supplier win a government contract?", use PhilGEPS (the government procurement portal), and treat an award notice naming the exact entity as the observation. Portal names, free versus paid access and search fields change over time [Unverified]. Record the URL you actually used and a capture, not what you remember.

**Data Privacy Act boundary (RA 10173).** Names, addresses and birth dates are *personal information*. Government-issued identifiers (such as SSS or TIN numbers), health records and similar are *sensitive personal information*, which carries stricter rules. Keep your collection lawful, proportionate and purpose-bound. In CTF work, stay with retired challenges and fictional or consenting personas, as established in CTF 00. If you see a sensitive identifier, write "present, not copied" in the ledger and move on.

**Timebox:** 15 minutes for one entity-type question. **Stop and re-triage if:** you have a record that matches only loosely and no second observation after 15 minutes. Write the status as Unverified and report which hypotheses remain open.

---

### Exit Check (Unassisted Production)

> [!question]  
> **Mechanism recall.** In your own words: what makes evidence diagnostic, and why is "three Debian-looking files" not three pieces of proof?
>
> > [!check]- Answer & Why  
> > Evidence is diagnostic when it looks different under different hypotheses. The three files were all explained equally well by Debian, Ubuntu and Kali because they share a packaging lineage. They are one source of support that fits every hypothesis, and so they do not separate any of them.

> [!question]  
> **Discrimination.** For "Is this process running as root?", you list H1 root and H2 non-root. You run `whoami`. Is that diagnostic? Write one overturn condition for H1.
>
> > [!check]- Answer & Why  
> > Yes, because it prints `root` under H1 and something else under H2. An overturn condition for H1: `id -u` prints anything other than `0`. The two commands read the same fact, so they corroborate weakly. A second, truly independent observation would be a file you can write only as root.

> [!question]  
> **Novel transfer.** Your challenge names a Philippine business as the target and asks whether it holds a procurement award. Write two hypotheses, the separating observation, and an overturn condition. State the timebox and what you will *not* copy into the ledger.
>
> > [!check]- Answer & Why  
> > H1: the entity won a government award. H2: a similarly named entity won it, and your target did not. The separating observation is an award notice naming the exact registered entity. This works only if you first confirm the entity's registered name with the correct registry. Overturn: the award names a different registered name or a different owner. Timebox: 15 minutes, then stop and re-triage. Do not copy sensitive identifiers. Write "present, not copied".

> [!question]  
> **Spiral link.** Your ledger row for the container example has status "Confirmed". Under what circumstance would you downgrade it to "Inference", and which earlier skill from ch01.it01 helps you notice?
>
> > [!check]- Answer & Why  
> > If `ID=` and the apt sources disagreed, you would no longer have two supporting observations, and the claim would be an Inference at best. The decomposition skill from ch01.it01 helps because "which distribution is this?" splits into "what does the system say about itself?" and "does a separate source corroborate that?". Each sub-question has its own answerable form.

---

### Retention Anchors

- **Primitives:** competing hypotheses (at least two); diagnostic evidence (distinguishes hypotheses); overturn condition (a specific, observable finding).
- **Causal edges:** a hypothesis with no possible contradiction teaches nothing. Evidence that fits all hypotheses leaves you where you started. Sources from the same lineage count as one.
- **Refuted misconceptions:** collecting support for the first guess finds support for any guess. More consistent evidence is not proof. Three Debian-looking files coexisted with an Ubuntu container.
- **Habit:** write H1, H2 and the overturn condition before opening any source. Record it in the ledger with the exact URL or path, retrieval time and capture. Mark Unverified when you cannot separate them in time.
