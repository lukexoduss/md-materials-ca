## Source independence and circular reporting

### Advance Organizer

You can already search, read web archives, run a reverse image search and query registries. Those methods **find** pages that support an answer. This unit tests whether two of those pages really give you **two** pieces of support.

Terms used below:

| Term | Plain meaning |
| --- | --- |
| **Claim** | One checkable statement, such as "coatis are also called Brazilian aardvarks" |
| **Upstream** | Where a source got the claim |
| **Origin** | The first point in that chain: an observation, record or invention not copied from anyone |
| **Collection path** | The route by which the fact reached the source |
| **Press release / commissioned report** | Material an organisation hands to the media, which many outlets may then rewrite |

> **Evidence base:** the main case is a **retired, publicly documented real-world incident, not a CTF challenge**. It involves a false animal nickname, so you can practise the method without investigating a target person.

### Entry Prediction

> [!question] Commit before reading on  
> In June 2010, *The Independent*, the *Daily Express* and the trade publication *Vet Times* all called the coati (a raccoon relative) a "Brazilian aardvark". All three are separately run publications.
>
> How many independent sources do you have for that nickname: 3, 2, 1, or "cannot tell yet"? Write down what you would need to see.

> [!check]- Answer & Why  
> With only the three names and dates, the answer is **cannot tell yet**. Separate owners show that there are three publishers. They do not show three collection paths. After tracing, the evidence points to one shared upstream, partly by inference.

### Intuition to Formalism (Concreteness Fading)

#### Concrete: what happened

1. **12 July 2008:** an edit to the English Wikipedia article "Coati" added "Brazilian Aardvarks" to its list of alternative names.
2. The editor, then a student, later told *The New Yorker* (2014) that he had made the name up.
3. **June 2010:** the name appeared in British coverage of exotic animals living wild.
4. Wikipedia's claim later cited a 2010 newspaper article (the *Telegraph*) as its evidence.

Step 4 closes a loop: Wikipedia feeds the press, then the press is cited to support Wikipedia. This is **circular reporting**. The path of footnotes you follow from one source to the next is a **citation chain**. A chain can also be hidden, when a writer copies without citing.

#### Representational: the chain

Arrows point from a source to what it relies on. Dashed arrows are inferences. The last arrow shows the loop closing.

```mermaid
flowchart TD
    V["Vet Times<br/>22 Jun 2010"] -->|"names as source"| R["Eden Wildlife Report<br/>2010"]
    E["Daily Express<br/>21 Jun 2010"] -.->|"inferred"| R
    I["The Independent<br/>21 Jun 2010"] -.->|"inferred"| R
    R -.->|"inferred"| W["Wikipedia coati edit<br/>12 Jul 2008"]
    T["Telegraph article<br/>2010"] -.->|"inferred"| W
    F["Footnote later added<br/>to that Wikipedia claim"] -->|"cites"| T
    W -->|"claim now supported by"| F
```

#### Abstract: the rule

Let $U_c(A)$ be source A together with everything upstream of it **for claim c**.

$$
\text{Independent}(A,B;c) \iff \text{both chains reach a traced origin, and } U_c(A)\cap U_c(B)=\varnothing
$$

This gives three possible verdicts:

| Verdict | What you found |
| --- | --- |
| **DEPENDENT** | The chains meet at any point, including when A copies B |
| **INDEPENDENT** | Both chains reach origins and never meet |
| **UNDETERMINED** | No meeting point found, but at least one chain has no traced origin |

"I found no link" belongs in the third row, not the second.

### First-Principles Mechanism & Misconceptions

#### Why copies add nothing

A second source helps because it has a chance to **disagree** if the first is wrong. A copy has little or no such chance: if the upstream is wrong, the copy repeats the error. Ten copies still depend on one original act of observing, recording or inventing.

Independence also belongs to a **claim**, not to a pair of websites. One article may contain its own interview (a new path) and a background fact lifted from Wikipedia (an old path).

#### Worked example: trace before counting

**Trigger:** several pages agree on an unusual detail.

| Rejected shortcut | Why it fails |
| --- | --- |
| Count search hits | Counts copies |
| Pick the most reputable outlet | Reputation does not reveal where this fact came from |
| Order by publication date | Earlier does not prove that later copied it |
| Compare sentence wording only | A rewrite can change every sentence and keep the same source |

**Step 1. Fix the claim.** "Coatis are also known as Brazilian aardvarks." *Why:* tracing "the article" as a whole mixes several chains.

**Step 2. Record what each source shows.**

| Source | Relevant content | How it was read for this unit (5 Dec 2026, PHT) |
| --- | --- | --- |
| *Vet Times* | "Coati (AKA the Brazilian aardvark) 10+ Cumbria"; names the Eden Wildlife Report, commissioned for the Eden TV channel | PDF opened directly |
| *Daily Express* | "There are also about 10 Brazilian aardvark in Cumbria" | Quotation in a Wikipedia reference note; article not opened |
| *The Independent* | "Coati (also known as the Brazilian aardvark): Cumbria" | Quotation on a Wiktionary citations page; article not opened |

These are research notes, not a finished evidence capture. In your own ledger, open each original or archived copy and save and hash it.

**Step 3. Follow attribution.** *Vet Times* names the report. Status: **Confirmed** that it attributes its material there. *Why:* a stated source is direct evidence of the path.

**Step 4. Where attribution is not visible, compare unusual details.** The *Express* has the same odd nickname, count and county, in the same week. Status of "*Express* relied on the report": **Inference**. *Why:* the match is hard to explain by separate observation, but I have not read a statement of derivation.

**Step 5. Go past the first shared node.** The report is not necessarily the origin. The 2008 edit is earlier, and the reporting on this case found no use of the name before it. Status of "report took the name from that chain": **Inference**. *Why:* "none found earlier" is a negative search result, and I have not read the report itself.

#### Run the independence test

This script follows your recorded "got it from" links. **It does not discover or verify them.** You supply them; it checks whether the two chains meet.

- **Target base:** Debian 12 or Kali, package `mawk` (`apt-get update && apt-get install -y mawk`)
- **Actually observed on:** Ubuntu 24.04, `mawk 1.3.4.20240123-1build1`. **Not run on Debian or Kali**, because no such image could be obtained here. Record your own `dpkg -l mawk`.
- **Cost:** free

```bash
# columns: source, its upstream, status of that link
printf '%s\t%s\t%s\n' \
 wp-edit-2008     ORIGIN       Confirmed \
 vettimes-2010    eden-report  Confirmed \
 express-2010     eden-report  Inference \
 independent-2010 eden-report  Inference \
 eden-report      wp-edit-2008 Inference > edges.tsv

cat > indep.awk <<'EOF'
BEGIN { FS = "\t" }
$3 == ''Confirmed'' || ($3 == "Inference" && inf) { up[$1] = up[$1] " " $2 }
function walk(n, s,    i, k, p) {
    if ((s, n) in seen) return          # guards against citation loops
    seen[s, n] = 1
    path[s] = path[s] " " n
    if (!(n in up)) { dangling[s] = 1; return }
    k = split(up[n], p, " ")
    for (i = 1; i <= k; i++)
        if (p[i] == "ORIGIN") rooted[s] = 1
        else walk(p[i], s)
}
END {
    walk(a, "A"); walk(b, "B")
    print "A:" path["A"]; print "B:" path["B"]
    k = split(path["A"], p, " ")
    for (i = 1; i <= k; i++) if (("B", p[i]) in seen) shared = shared " " p[i]
    if (shared != "") print "DEPENDENT, shared:" shared
    else if (dangling["A"] || dangling["B"] || !rooted["A"] || !rooted["B"])
        print "UNDETERMINED, a chain has no traced origin"
    else print "INDEPENDENT on the recorded edges"
}
EOF

for inf in 0 1; do
  echo "--- inf=$inf"
  awk -v a=vettimes-2010 -v b=express-2010 -v inf=$inf -f indep.awk edges.tsv
done
```

Observed program output (the `--- inf=` separator lines are omitted):

```text
A: vettimes-2010 eden-report
B: express-2010
UNDETERMINED, a chain has no traced origin
A: vettimes-2010 eden-report wp-edit-2008
B: express-2010 eden-report wp-edit-2008
DEPENDENT, shared: eden-report wp-edit-2008
```

`inf=0` uses only Confirmed links. `inf=1` also uses inferred ones. The honest report is: "Dependence is an **Inference**. On confirmed links alone it is undetermined. Either way, I cannot count these as two independent sources."

The `ORIGIN` row rests on the editor's account as reported by others, so keep that attribution in your ledger.

#### The failed path

**Wrong hypothesis:** "Several publications used the name in June 2010, so it is an established name, confirmed independently of Wikipedia."

**Evidence that kills the independence argument:** the 2008 edit predates the coverage; *Vet Times* names a single report; and the *Express* repeats that report's nickname, count and county.

**What it corrects:** agreement measures independence only after you know how each source came to agree.

#### Misconception 1: "Two websites saying the same thing are two sources"

- **Predict:** two sites state an identical, unusual figure. Is that stronger than one?
- **Refute:** the *Express* and *Vet Times* case shows two publishers leading back to the same material.
- **Repair:** count **traced, separate origins**, not websites.

#### Misconception 2: "A reputable outlet needs no corroboration"

- **Predict:** a major newspaper's obituary quotes a composer. Can you accept the quote as his?
- **Refute:** after composer Maurice Jarre died in March 2009, a university student added an invented quote to Jarre's Wikipedia article. It appeared in obituaries including the *Guardian*'s and the London *Independent*'s. The *Guardian* later published a correction. According to the *Irish Times*, corrections followed only after the student contacted newspapers.
- **Repair:** reputation can be a reason to read a source early. You still ask where **this particular fact** came from. A correction is also worth looking for.

#### Timebox, stop rule and privacy boundary

**Novice timebox:** 15 minutes per pair of sources: 2 to fix the claim, 10 to trace, 3 to record the verdict.

**Stop and re-triage if:**

- After 10 minutes a chain still has no origin. Mark it UNDETERMINED and look for a source with a different collection path.
- Both chains hit the same node. Stop counting them as two; further downstream copies will not help.
- The next step would require identifying or profiling a private person. Stop unless it is necessary, lawful and proportionate to your stated purpose.

**Data Privacy Act (RA 10173):** testing independence does not give you permission to collect more personal information. Here, the claim can be traced without pivoting on the editor's network address or accounts, even though an edit history can expose such details. The students in both cases are described by role, because their names add nothing to this lesson.

### Contrasting Cases

#### Case A: dependent, Philippine example

The poem *Sa Aking Mga Kabata* is popularly attributed to José Rizal as a childhood work. Its earliest known publication is a 1906 book by Hermenegildo Cruz, after Rizal's death. The stated chain runs:

**Rizal (alleged) → Saturnino Raselis (alleged) → Gabriel Beato Francisco → Cruz → later reprints**

A textbook and a website that both rely on Cruz are **one** path, however many decades separate them. No manuscript in Rizal's hand is known. Historians have disputed the attribution; Ramon Guillermo (2021) found no evidence that Raselis existed and proposed Francisco as the likely author, while noting that the case for him may not yet be very strong. Showing that support is thin does **not** by itself show who wrote the poem.

#### Case B: separate paths, same 2009 incident

**Claim:** the Jarre text was added to Wikipedia after his death.

- **Path 1:** the student's own account.
- **Path 2:** Wikipedia's revision history, the site's timestamped log of edits, which the *Irish Times* reported as showing the insertions.

One comes from a participant; the other from a system record. For the timing claim, these are separate paths. Two newspapers retelling the student's account would not be. In your own work, open the revision log yourself; a newspaper's description of it is a step removed.

#### Case C: Philippine registries (patterns, not real findings)

| Pair | Claim | Verdict and reason |
| --- | --- | --- |
| SEC record + company website repeating its filed address | "The company operates at this address" | **Dependent:** both statements come from the company |
| PhilGEPS notice + aggregator repost of it | "This procurement was posted" | **Dependent:** the repost copies the notice |
| SEC record + your lawful, in-scope observation from public street-level imagery of company signage | "The company had a presence at this address" | **Potentially independent:** filing and imagery are different paths, but check dates and entity identity |

#### Non-example: this is not corroboration

A live page plus its web-archive capture is **one source at two times**. The capture can show that the text existed then. It does not give the text a second origin.

### Exit Check (Unassisted Production)

> [!question] Faded example  
> Add *The Independent* to the trace. Compare it with the *Express*. Which links would you record, with what status? What verdicts do you expect with `inf=0` and `inf=1`?

> [!check]- Answer & Why  
> Record `independent-2010 → eden-report` as **Inference**: the nickname and county match, but this unit's evidence includes no statement of derivation from the article itself. The count is not in the quoted caption, so this match is weaker than the *Express* match.
>
> With `inf=0`: **UNDETERMINED**, because neither newspaper has a confirmed upstream link. With `inf=1`: **DEPENDENT**, sharing `eden-report` and `wp-edit-2008`. Reading the full article could change the recorded links.
>
> Run it with `a=express-2010 b=independent-2010`.

> [!question] Mechanism recall  
> Why can a copy not corroborate its upstream? Why is "no shared node found" not enough for INDEPENDENT?

> [!check]- Answer & Why  
> A copy inherits the upstream's error, so it offers no separate chance to expose it. Missing a shared node may only mean that a chain is untraced. Independence needs both chains to reach origins without meeting.

> [!question] Discrimination  
> Article A cites Wikipedia for a person's founding year of a business. Article B is on a different news site, has different wording and cites nothing. Are they independent?

> [!check]- Answer & Why  
> **UNDETERMINED** on these facts. Different wording and ownership do not trace B. Look for an interview, a record or a stated source. Also check what the date means: a registration date and a claimed founding date answer different questions.

> [!question] Novel transfer (hypothetical)  
> A challenge asks where a photo was taken. A blog and a social post both name the same town beside the same image. A reverse image search shows that the post appeared earlier. What do you do?

> [!check]- Answer & Why  
> Treat the location labels as possibly one chain; "earlier" alone neither proves copying nor makes the post the origin. Then use a different path: extract signs, road markings or vegetation and verify the place against satellite and street-level imagery. Matching pixels corroborate that the image was reused, not that its caption is true.

> [!question] Spiral link: archives and registries  
> You have a company's "About" page, an archived copy of it, and a news profile quoting its press release. All give the same founding year. How many origins have you shown for the year?

> [!check]- Answer & Why  
> At most **one company-controlled origin**, if the page and release carry the company's own statement. The archive is the same page at another time. A registry might establish a registration date, which may differ from the founding year. Its self-filed fields may also lead back to the company.

### Retention Anchors

**Primitives**

- **Independent source:** a distinct collection path to the same claim.
- **Circular reporting:** a claim returns, through other sources, to support itself.
- **Independence test:** fix the claim, trace both chains, then check origins and shared nodes.

**Causal edges**

- Shared upstream → shared error → agreement adds no independent check.
- Untraced chain → UNDETERMINED.
- Press or reference-work repetition → looks like wider support, even when no new evidence exists.

**Refuted**

- "Two websites means two sources."
- "A reputable outlet needs no corroboration."
- "A later copy or archive capture is a second witness to the fact."

**One-line field habit:** *Where did each one get this?*

### Sources

- [Vet Times, 22 June 2010 coverage of the Eden Wildlife Report (PDF)](https://www.vettimes.co.uk/app/uploads/wp-post-to-pdf-enhanced-cache/1/scorpions-wild-cats-and-parakeets-on-the-loose-in-great-britain.pdf)
- [Wiktionary: citations for "Brazilian aardvark"](https://en.m.wiktionary.org/wiki/Citations:Brazilian_aardvark)
- [Wikipedia: Brazilian aardvark](https://en.wikipedia.org/wiki/Brazilian_aardvark)
- [The Dish: excerpt of *The New Yorker*, "How a Raccoon Became an Aardvark"](https://dish.andrewsullivan.com/2014/05/26/the-invention-of-the-brazilian-aardvark) (the full original was not opened)
- [Irish Times: the Jarre quote hoax](https://www.irishtimes.com/news/student-s-wikipedia-hoax-quote-used-worldwide-in-newspaper-obituaries-1.759391)
- [Columbia Journalism Review: the *Guardian* correction](https://www.cjr.org/behind_the_news/the_wikiback_effect.php)
- [Wikipedia: Sa Aking Mga Kabata](https://en.wikipedia.org/wiki/Sa_Aking_Mga_Kabata)
- [Inquirer: "Did young Rizal really write poem for children?"](https://newsinfo.inquirer.net/45479/did-young-rizal-really-write-poem-for-children)
- [Guillermo, *Humanities Diliman* 18:2 (2021)](https://journals.upd.edu.ph/index.php/humanitiesdiliman/article/download/8532/7470)
