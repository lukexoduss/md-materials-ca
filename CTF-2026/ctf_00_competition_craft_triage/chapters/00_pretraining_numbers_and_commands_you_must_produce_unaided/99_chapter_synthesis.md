## Chapter 0 Synthesis: Pretraining: Numbers and Commands You Must Produce Unaided

This chapter gave you one pipeline. You turn a board into a probability, a probability into a rate, and a rate into a written order. A calculator or paper table does the sorting, and the first 90 seconds with a file feed the whole thing. The sheet below mixes the units, because in a real event they arrive mixed.

### Cross-Unit Mental Model Map

```mermaid
flowchart LR
  B["Board data<br/>solves ÷ scoring teams = f"] --> P["p on the grid<br/>0.05 · 0.1 · 0.25 · 0.5 · 0.75"]
  F["First 90 seconds<br/>file · xxd · strings head and tail · list archive"] -->|"one-step cue, no more"| P
  F -->|"cheap or costly format"| M["Assumed minutes<br/>stated out loud"]
  P --> EV["EV = p × points"]
  EV --> R["Rate = EV × 60 ÷ minutes"]
  M --> R
  CC["Ceiling check<br/>points ÷ hours"] -.->|"below the leader, drop the card"| D
  R --> C["Calculator<br/>sorted with key and reverse=True<br/>or a paper table"]
  C --> D["Written decision<br/>order · budgets · hard stops · time estimate"]
  D --> W["Work the top card"]
  W -->|"finishes · dies · estimate changes"| R
  W --> L["Card log<br/>guess · minutes · solved or not"]
  L --> A7["Chapter 7 autopsy"]
```

Read it as a loop. The board and the artifact feed p and the minutes, those make a rate, and the rate becomes a written order. Every change to a card sends you back to the rate step. The card log feeds the Chapter 7 autopsy.

### Side-by-Side Discrimination Table

| Confusable pair | Use the first when… | Use the second when… | Failure mode if you swap them |
| --- | --- | --- | --- |
| **EV vs rate** | You only need the expected points of one card | You are comparing cards, because time differs | Equal EV looks like equal value, so you pick the slow card |
| **Points vs rate** | Never use points alone to rank | Always rank by rate | The biggest card wins, and you burn the hour on a long shot |
| **f vs p** | $f$ is what the field did (solves ÷ *scoring* teams) | $p$ is yours, snapped to the grid and shifted at most one step for a cue unique to this challenge | Using registered teams changes $f$ silently. Counting a cue every challenge shares double-counts it |
| **Ceiling check vs full rate** | Rates look wrong, or you want to kill a card without estimating p | You are ranking the survivors | Spending a minute estimating p on a card that cannot win |
| **Extension vs first bytes** | Treat the extension as a label | Treat `xxd` bytes as the measurement | Trusting `.jpg` and opening the wrong tool |
| **`strings` at head only vs both ends** | Head only never | Check both ends | Missing what is appended to a file |
| **List vs extract** | List the archive first | Extract only after the listing | Unpacking something you have not understood yet |
| **A string vs the answer** | A readable string is a lead | Completion needs the flag | Marking a card done on a filename |
| **`key=rate` vs `key=rate()`** | Pass the function with no parentheses so `sorted` can call it | Parentheses call it now, once, with no argument | A `TypeError` at the worst moment |
| **`return` vs computing** | A function that computes a value must `return` it | Without it the function gives back `None` | Every key is `None`, and sorting fails |
| **Sunk time vs remaining time** | Decide using the remaining minutes and the current p | Time already spent never enters the rate | Staying on a dying card because you have "put so much in" |
| **Clear ranking vs tie** | Rates differ by more than a factor of 2: trust the order | Rates within a factor of 2: call it a tie and break it by something other than arithmetic | Trusting a close ranking more than the guesses behind it |
| **Code vs paper table** | Code works unaided and runs | It fails at minute 25: switch to paper | Debugging syntax while the clock runs. The logic matters more than the language |

### Interleaved Practice Set

> [!question] **Problem 1: The first board**  
> Twenty teams have scored so far. You write down the board and your minute assumptions:
>
| Card | Points | Teams that solved it | Assumed minutes |
| --- | --- | --- | --- |
| A | 200 | 5 | 60 |
| B | 400 | 1 | 45 |
| C | 100 | 10 | 30 |
| D | 50 | 15 | 60 |
>
> (a) Snap each $f$ to a grid value and rank the cards by rate. (b) Which card can the ceiling check kill without estimating p at all? (c) Which two wrong rankings does this board tempt you into?

> [!check]- Answer & Why  
> **(a)** $f = 5/20, 1/20, 10/20, 15/20$ gives $p = 0.25, 0.05, 0.5, 0.75$, all exactly on the grid.
>
| Card | EV | Rate (per hour) |
| --- | --- | --- |
| C | 50 | 50 × 60 ÷ 30 = **100** |
| A | 50 | 50 × 60 ÷ 60 = **50** |
| D | 37.5 | 37.5 × 60 ÷ 60 = **37.5** |
| B | 20 | 20 × 60 ÷ 45 = **26.7** |
>
> The order is **C, A, D, B**.
>
> **(b)** Card D. Its ceiling is 50 points ÷ 1 hour = 50 per hour, even if p were 1. That is already no better than A and far below C's 100, so it cannot lead.
>
> **(c)** Ranking by points puts B first, which is the worst card on the board after D. Ranking by EV ties A and C at 50, but C's rate is double A's. Equal EV is not equal value, because time differs.

> [!question] **Problem 2: The calculator that won't sort**  
> You snap this board to the grid first: *web* was solved by 5 of 20 scoring teams, and *crypto* by 2 of 20. Then you run this:
>
> 
>
```python
cards = [
    {"name": "web",    "p": ???, "points": 200, "minutes": 60},
    {"name": "crypto", "p": ???, "points": 300, "minutes": 90},
]

def rate(card):
    ev = card["p"] * card["points"]
    ev * 60 / card["minutes"]

ranked = sorted(cards, key=rate(), reverse=True)
```
>
> (a) Fill in the two p values. (b) Name both bugs and what each one does. (c) After you fix them, what is the ranking? (d) The output comes out with *crypto* first. What do you check?

> [!check]- Answer & Why  
> **(a)** web: $f = 0.25$, so p = 0.25. crypto: $f = 0.1$, so p = 0.1.
>
> **(b)** Bug 1: `key=rate()` calls the function immediately with no argument, so Python raises a `TypeError`. The key function is passed *without parentheses*. Bug 2: `rate` never `return`s, so it gives back `None` for every card. Even with the call fixed, sorting two `None` keys fails. A function that computes a value must `return` it.
>
> **(c)** The fixed code returns `ev * 60 / card["minutes"]` and uses `key=rate`. Web is 0.25 × 200 = 50 EV, so 50 per hour. Crypto is 0.1 × 300 = 30 EV, so 20 per hour. The ranking is **web, then crypto**.
>
> **(d)** Check `reverse=True`. `sorted()` defaults to ascending, so without it the lowest rate comes first. Also remember that `sorted()` returns a *new* list. Use `ranked`, not `cards`, afterward.

> [!question] **Problem 3: The holiday photo**  
> A 150-point challenge hands you `holiday.jpg`. Two of 40 scoring teams have solved it. You run `file`, then `xxd | head -n 2`, then `strings` at both ends, and the results are:
>
> - `file` says "Zip archive data".
> - The first four bytes are `50 4b 03 04`. (A real JPEG starts with `ff d8 ff`.)
> - `strings` at the tail shows the names `notes.txt` and `key.png`.
>
> (a) What is the next command, and what do you not do yet? (b) Give p and the rate if you assume 20 minutes. (c) Another card is worth 300 points, has p = 0.1, and needs 90 minutes. Which goes first?

> [!check]- Answer & Why  
> **(a)** List the archive (for example `unzip -l holiday.jpg`) before extracting anything. Do not open it in an image viewer and do not extract yet. The extension is a label, and the bytes are the measurement. The names in `strings` are a lead, not the answer.
>
> **(b)** $f = 2/40 = 0.05$. The readable names are a cue specific to this challenge, so shift **exactly one step** to p = 0.1. EV = 0.1 × 150 = 15, and rate = 15 × 60 ÷ 20 = **45 per hour**.
>
> **(c)** The 300-point card has EV 30 and rate 30 × 60 ÷ 90 = 20 per hour. The 150-point card goes first, since 45 beats 20. Points alone would have sent you the other way. Their rates differ by more than a factor of 2, so this is not a tie.

> [!question] **Problem 4: Forty minutes in**  
> You are 40 minutes into card A (200 points). You originally set p = 0.25 and 60 minutes, and you skipped the file probes at the start. Now you run `file` and the head and tail checks, and they show a format your plan does not cover. You re-estimate p = 0.1 with 50 more minutes needed. Card C (100 points, p = 0.5, 30 minutes) is waiting. Continue or switch, and what does the 40 minutes change?

> [!check]- Answer & Why  
> Card A's remaining rate is 0.1 × 200 × 60 ÷ 50 = **24 per hour**. Card C's rate is 0.5 × 100 × 60 ÷ 30 = **100 per hour**. Switch. The gap is more than a factor of 2, so this is not a tie.
>
> The 40 minutes changes nothing. Sunk time never enters the rate, and the decision uses only remaining minutes and the current p. An estimate that changes is a trigger to re-rank what remains. The real lesson is to run the first 90 seconds of probes *before* you commit, when finding this out costs nearly nothing.

### Novel Transfer Challenge

> [!question] **The last two hours, on paper**  
> It is minute 0 of the final 120 minutes. Your laptop has died, so you have paper only. Forty teams have scored. The board has four cards:
>
| Card | Points | Teams that solved it | Assumed minutes |
| --- | --- | --- | --- |
| Dusk | 100 | 20 | 40 |
| Lantern | 200 | 10 | 60 |
| Ledger | 300 | 4 | 90 |
| Vault | 250 | 2 | 45 |
>
> Vault's download is named `notes.txt`. You fingerprint it: `file` says "Zip archive data", the first bytes are `50 4b 03 04`, and `strings` at both ends shows nothing readable. Listing the archive shows two entries named `a.bin` and `b.bin`.
>
> Write the decision your procedure should end with: the order, a budget and hard stop for each card you will work, and a time estimate. Say what you decided about the cards you will not work, and what you will do with any leftover time.

> [!check]- Answer & Why  
> **Snap p.** The values are $f = 0.5, 0.25, 0.1, 0.05$ for Dusk, Lantern, Ledger, Vault, all exactly on the grid. Vault's file is a zip regardless of its `.txt` name, since the extension is a label and the bytes are the measurement. Nothing readable turned up, so there is no cue and no shift. Vault stays at p = 0.05.
>
> **Rates.**
>
| Card | EV | Rate (per hour) |
| --- | --- | --- |
| Dusk | 50 | 50 × 60 ÷ 40 = **75** |
| Lantern | 50 | 50 × 60 ÷ 60 = **50** |
| Ledger | 30 | 30 × 60 ÷ 90 = **20** |
| Vault | 12.5 | 12.5 × 60 ÷ 45 = **16.7** |
>
> **The written decision.**
>
> - **Order:** Dusk, then Lantern.
> - **Budgets and hard stops:** Dusk gets 40 minutes, with a hard stop at minute 40. Lantern gets 60 minutes, with a hard stop at minute 100. A hard stop is a time on the clock, not a feeling.
> - **Time estimate:** about 100 minutes for roughly 100 expected points, which is EV 50 + 50.
> - **Ledger and Vault:** their rates (20 and 16.7) are within a factor of 2 of each other, so call it a tie. Neither fits in the leftover 20 minutes anyway, since they need 90 and 45.
> - **Leftover time:** the 20 spare minutes are a buffer against overruns on the top two. If Dusk or Lantern finishes, dies, or changes its estimate early, re-rank what remains and spend the freed time on whichever card now fits.
>
> **Why this is the right answer.** Ranking by points would start with Ledger or Vault and spend the hour on long shots. The plan stays on paper because the procedure only needs multiplication and division. The ranking between the top two and the bottom two is clear, since the rates differ by more than a factor of 2. Whatever happens, log each card's estimated rate, actual minutes, and solved or not. Chapter 7's autopsy template reuses exactly that record.