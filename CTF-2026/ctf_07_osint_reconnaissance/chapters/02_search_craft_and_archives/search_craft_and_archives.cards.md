---
deck: Tech::CA-CTF::ctf_07_osint_reconnaissance
tags: [weave, ch02]
status: draft
---

<!-- anki-mod: 1796868422 -->
<!-- anki-hash: 80be36fff2 -->
<!-- anki-id: 1796868422466 -->
<!-- status: approved -->
Q: [Ch2 / Search operators] A search returns an account with only a similar name to the target. Why not log it as the target, and what do you look for first?  
A: A name match is one weak attribute that many people can share. Look for a second independent attribute that ties the account to the target.  
Extra: Logging a similar name as the target turns a guess into a ledger claim.
---
<!-- anki-mod: 1796868422 -->
<!-- anki-hash: b6f16a9beb -->
<!-- anki-id: 1796868422597 -->
<!-- status: approved -->
Q: [Ch2 / Search operators] A query returns zero results. What is the rule for what to do next, and why that rule?  
A: Change one thing, then re-run. After three changes with no result, stop and re-triage.  
Extra: Changing one variable shows which change mattered; endless tweaking burns time on a query that may be the wrong approach.
---
<!-- anki-mod: 1796868422 -->
<!-- anki-hash: 66ecc5a907 -->
<!-- anki-id: 1796868422732 -->
<!-- status: approved -->
Q: [Ch2 / Search operators] Two search engines return different result lists for the same query. Do you pick the more convincing list or record both?  
A: Record both lists.  
Extra: The disagreement is itself data about index coverage, and choosing the list you prefer bakes your bias into the ledger.
---
<!-- anki-mod: 1796868422 -->
<!-- anki-hash: e5e46d4ae3 -->
<!-- anki-id: 1796868422868 -->
<!-- status: approved -->
Q: [Ch2 / Search operators] What must every query state before you run it, and what does that requirement prevent?  
A: It must name the two hypotheses it separates. This prevents running queries that cannot change your conclusion.  
Extra: A query that would return the same result under both hypotheses tells you nothing.
---
<!-- anki-mod: 1796868422 -->
<!-- anki-hash: 7734eb6cdb -->
<!-- anki-id: 1796868422990 -->
<!-- status: approved -->
Q: [Ch2 / Evidence ledger] Which five fields does a ledger row carry?  
A: Claim, URL, retrieval time, capture, and status.  
Extra: Retrieval time and capture let someone else check what you saw even after the live page changes.
---
<!-- anki-mod: 1796868423 -->
<!-- anki-hash: 3dfa56f229 -->
<!-- anki-id: 1796868423110 -->
<!-- status: approved -->
Q: [Ch2 / Search operators] Two pages by the same author agree with each other. What does that establish, and what does it not?  
A: It supports that the two accounts belong together. It does not show that the content is true.  
Extra: Agreement within one author is one source repeating itself, not corroboration.
---
<!-- anki-mod: 1796868423 -->
<!-- anki-hash: a96202a90b -->
<!-- anki-id: 1796868423238 -->
<!-- status: approved -->
Q: [Ch2 / Error traps] Why is reading search rank as reliability an error?  
A: Rank reflects the engine's ordering signals such as relevance and popularity, not whether the page is accurate or authentic.  
Extra: A top result can be a scraper or a mirror, so reliability has to come from checking the source, not its position.
---
<!-- anki-mod: 1796868423 -->
<!-- anki-hash: 0168cf284b -->
<!-- anki-id: 1796868423357 -->
<!-- status: approved -->
Q: [Ch2 / Error traps] Why is "no results" not the same as "does not exist"?  
A: The engine may not have indexed the page, the page may be excluded or blocked, or your query may not match its wording.  
Extra: Absence in one index is a limit of that index, not a negative finding about the world.
---
<!-- anki-mod: 1796868423 -->
<!-- anki-hash: 702ad13da5 -->
<!-- anki-id: 1796868423493 -->
<!-- status: approved -->
Q: [Ch2 / Search operators] What should you do before trusting an operator's behaviour in a real search, and why?  
A: Test it on a known page where you already know the expected result.  
Extra: Engines change how operators behave, so an untested operator can silently return misleading results.
---
<!-- anki-mod: 1796868423 -->
<!-- anki-hash: 779ea8159d -->
<!-- anki-id: 1796868423614 -->
<!-- status: approved -->
Q: [Ch2 / Search operators, transfer] You find a username string on a leaked screenshot and suspect it belongs to a profile on one platform. Write the query shape and the second step if it returns a profile with a matching handle only.  
A: Query: the exact handle in quotes plus `site:` for the suspected platform. If only the handle matches, treat it as unconfirmed and look for a second attribute before logging it.  
Extra: A handle can be reused by unrelated people, so one matching attribute is a lead, not an identification.
---
<!-- anki-mod: 1796868423 -->
<!-- anki-hash: 0ac72d6288 -->
<!-- anki-id: 1796868423737 -->
<!-- status: approved -->
Q: [Ch2 / Search operators, transfer] Your query for an exact string on `site:` returns nothing. List the sensible next move and when you stop.  
A: Change one element, for example the platform, the quoting or one term, and re-run. After three changes without a result, stop and re-triage the approach.  
Extra: This keeps the search disciplined and makes it clear which change caused any new result.
---
<!-- anki-mod: 1796868423 -->
<!-- anki-hash: 2754cf493b -->
<!-- anki-id: 1796868423868 -->
<!-- status: approved -->
Q: [Ch2 / Web archives] What does a capture timestamp C actually bound, and what can it never fix?  
A: C bounds the page's existence from above: the page existed by C. It never fixes P, the time the content was published.  
Extra: C is set by the crawler's fetch time, so the content may have been online long before it.
---
<!-- anki-mod: 1796868423 -->
<!-- anki-hash: 9ba4c90386 -->
<!-- anki-id: 1796868423986 -->
<!-- status: approved -->
Q: [Ch2 / Web archives] Why can a replayed archive screen show a page that no real visitor ever saw?  
A: Replay assembles the page from many captures, such as the HTML, images and scripts, which may have been fetched at different times.  
Extra: The composite can combine versions that never coexisted, so cite the individual captures, not the rendered screen.
---
<!-- anki-mod: 1796868424 -->
<!-- anki-hash: 42850b6a59 -->
<!-- anki-id: 1796868424111 -->
<!-- status: approved -->
Q: [Ch2 / Web archives] Why does archive-only corroboration count as one source?  
A: A single collector is vouching for its own captures, so a second archive page from the same collector is not independent.  
Extra: Independence requires a different collector with its own fetch.
---
<!-- anki-mod: 1796868424 -->
<!-- anki-hash: 4913ba249f -->
<!-- anki-id: 1796868424238 -->
<!-- status: approved -->
Q: [Ch2 / Web archives] A CDX query returns no row for a URL. Why is that not a negative finding?  
A: Absence of a row can come from crawl gaps or exclusions such as robots rules or removal requests, not only from the page never existing.  
Extra: The index shows what was captured, not everything that existed.
---
<!-- anki-mod: 1796868424 -->
<!-- anki-hash: 5f9053257c -->
<!-- anki-id: 1796868424362 -->
<!-- status: approved -->
Q: [Ch2 / Web archives] Which four CDX row fields does the chapter name, and which one helps you tell whether two captures hold the same content?  
A: `timestamp`, `original`, `statuscode` and `digest`. The `digest` helps you compare content between captures.  
Extra: Matching digests suggest identical content, which saves you from reading every capture.
---
<!-- anki-mod: 1796868424 -->
<!-- anki-hash: 8bae33ffca -->
<!-- anki-id: 1796868424494 -->
<!-- status: approved -->
Q: [Ch2 / Web archives] Compare querying the CDX index with using Save Page Now. Which is passive and which is active, and why does it matter?  
A: Querying the index is passive, because you only read what exists. Save Page Now is active, because it triggers a new fetch of the target.  
Extra: An active step leaves a trace and creates a new capture, so it needs its own scoping decision.
---
<!-- anki-mod: 1796868424 -->
<!-- anki-hash: 9a5c6afe0c -->
<!-- anki-id: 1796868424619 -->
<!-- status: approved -->
Q: [Ch2 / Web archives] Archive timestamps are 14-digit UTC values. What step do you take before comparing one with a date in Manila?  
A: Convert it from UTC to Manila time, which is UTC+8.  
Extra: Skipping conversion can shift an event across a date boundary and break an ordering argument.
---
<!-- anki-mod: 1796868424 -->
<!-- anki-hash: a2004220f6 -->
<!-- anki-id: 1796868424745 -->
<!-- status: approved -->
Q: [Ch2 / Web archives, ledger] What does it mean that a ledger row carries a separate status per derived claim?  
A: Each claim you derive from a capture, such as existence, content or authorship, is graded on its own instead of sharing one status.  
Extra: A capture can strongly support that a page existed while saying nothing about who wrote it.
---
<!-- anki-mod: 1796868424 -->
<!-- anki-hash: 56d9c0791c -->
<!-- anki-id: 1796868424868 -->
<!-- status: approved -->
Q: [Ch2 / Privacy boundary] What test does the chapter apply to decide whether an OSINT step is acceptable under the DPA, and who may be a target in CTF work?  
A: The step must be lawful, proportionate and purpose-bound. In CTF work, targets are only fictional or consenting personas.  
Extra: Public availability alone does not make collection proportionate or purposeful.
---
<!-- anki-mod: 1796868424 -->
<!-- anki-hash: 4f27f2c3a1 -->
<!-- anki-id: 1796868424988 -->
<!-- status: approved -->
Q: [Ch2 / Triage, transfer] You have spent 5 minutes retrieving an archived page and have only one collector. What do the time limits tell you to do?  
A: Give yourself up to 10 minutes to find a second collector. If you still have none, log what you have, with a status that reflects single-source support, and move on.  
Extra: The limits stop one stubborn claim from consuming the whole session.
---
<!-- anki-mod: 1796868425 -->
<!-- anki-hash: 394365360e -->
<!-- anki-id: 1796868425127 -->
<!-- status: approved -->
Q: [Ch2 / Next unit] How does the next unit's timestamp differ from an archive capture timestamp, and what carries over?  
A: It is a timestamp stored inside files, such as metadata, rather than one set by a collector's fetch. The same discipline carries over: record it with its source and check what it can and cannot show.  
Extra: An in-file timestamp can be written or edited by the file's creator, so it needs the same cautious claim-by-claim handling.
