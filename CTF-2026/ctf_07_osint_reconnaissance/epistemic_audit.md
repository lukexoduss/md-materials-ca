# Epistemic Curriculum Audit: CTF 07 — OSINT & Reconnaissance

> [!danger] Verdict: `FAIL` (confidence: 0.98)
> Author: `claude` | Critic: `chatgpt` | Checked: `2026-12-04T21:07:19.795319+00:00`

## Executive Summary

The curriculum demonstrates strong novice-oriented instructional design, but contains material technical and legal inaccuracies that prevent a passing verdict. The most serious issues are the incorrect treatment of consent as the decisive legal basis for personal-data processing, an overbroad classification of birth dates and schools as sensitive personal information, and Python syntax errors in the plan-validation example. The supplied curriculum also contains incomplete units and several insufficiently explained technical boundaries.

## Findings

### 1. [CRITICAL] `technical_error` @ The Data Privacy Act boundary and passive collection
- **Claim / Passage:** Invariant: a step is in scope only if the subject is fictional or consenting, the challenge is retired, any active step is explicitly authorized, and the data taken is limited to what the question needs.
- **Critique:** This presents consent as a necessary legal condition for processing personal information. Under Sections 12 and 13 of RA 10173, consent is only one possible criterion for lawful processing. Other lawful criteria exist, including contractual necessity, legal obligation, protection of vital interests, public authority, and legitimate interests, subject to applicable requirements. The invariant conflates a deliberately conservative CTF safety policy with the actual legal requirements of the DPA.
- **Suggested Fix:** Explicitly distinguish legal permissibility from CTF authorization. Explain that fictional or consenting subjects are the course's conservative practice boundary, not an exhaustive statement of lawful processing under the DPA. Introduce Sections 12 and 13 and explain that real-world processing requires an applicable lawful basis and compliance with other applicable requirements.

### 2. [HIGH] `technical_error` @ The Data Privacy Act boundary and passive collection
- **Claim / Passage:** A birth date or a school is therefore sensitive, which surprises most novices.
- **Critique:** The classification is overgeneralized. Section 3(l) identifies age and education as categories of sensitive personal information, but it does not establish that every reference to a birth date or school automatically constitutes sensitive personal information. The context, identifiable individual, and nature of the information matter. A school's name, for example, is not inherently sensitive personal information.
- **Suggested Fix:** Revise to explain that information revealing an identifiable person's age or education may constitute sensitive personal information. Distinguish an individual's educational record or age from a general reference to a school or institution.

### 3. [HIGH] `boundary_gap` @ The Data Privacy Act boundary and passive collection
- **Claim / Passage:** The Data Privacy Act boundary and passive collection
- **Critique:** The explanation does not adequately distinguish the DPA's applicability, lawful basis, and statutory exclusions. Section 4(a) is discussed, but other potentially relevant exclusions and processing contexts are not introduced. The statement that even a quick lookup is processing could lead novices to believe that every lookup automatically violates the DPA.
- **Suggested Fix:** Add a short applicability decision tree distinguishing personal-data processing, applicability of the Act, applicable lawful basis, statutory exclusions, and compliance obligations. Clarify that an activity constituting processing does not automatically constitute unlawful processing.

### 4. [HIGH] `technical_error` @ Decomposing a question into answerable sub-questions
- **Claim / Passage:** nodes = {n["id"]\: n for n in plan["nodes"]}
- **Critique:** The displayed Python contains an invalid backslash before the dictionary-comprehension colon. The expression raises a SyntaxError if copied literally. The later loop also contains an invalid backslash: `for n in plan["nodes"]\:`. Consequently, the supplied validator cannot execute as displayed, and the claimed observed output is not reproducible from the published code.
- **Suggested Fix:** Remove the stray backslashes. The correct expressions are `nodes = {n["id"]: n for n in plan["nodes"]}` and `for n in plan["nodes"]:`. Verify the complete code by running both the valid and deliberately broken plans using the stated Python version.

### 5. [HIGH] `technical_error` @ Decomposing a question into answerable sub-questions
- **Claim / Passage:** if n["id"] in parents: continue  # only leaves need an observable
- **Critique:** The validator identifies leaves by checking whether their IDs appear in the parent set, but does not validate whether the plan is actually a valid tree. The `nodes` dictionary is constructed but never used. Duplicate IDs, nonexistent parent references, disconnected nodes, and cycles are not detected. A malformed investigation plan could therefore pass validation.
- **Suggested Fix:** Validate unique node IDs, existence of every referenced parent, root consistency, connectivity, and absence of cycles. Also verify that each leaf has an observable and stop condition. Either remove the unused `nodes` variable or use it for structural validation.

### 6. [MEDIUM] `boundary_gap` @ Decomposing a question into answerable sub-questions
- **Claim / Passage:** "one path with a recorded 404, or every named path returns 200"
- **Critique:** The stop condition assumes HTTP responses fall into two useful categories: 404 and 200. Real investigations encounter redirects, 403 Forbidden, 401 Unauthorized, 429 rate limits, 5xx errors, timeouts, and other responses. A 403 does not establish that a resource is absent, and a 404 does not conclusively establish historical absence.
- **Suggested Fix:** Introduce explicit handling for HTTP status classes, redirects, network failures, and ambiguous responses. State that a 404 establishes only the observed response at the retrieval time, not historical nonexistence.

### 7. [MEDIUM] `misconception` @ Decomposing a question into answerable sub-questions
- **Claim / Passage:** "one logged negative, then stop"
- **Critique:** A negative search result is treated as a potentially complete answer without sufficiently explaining the limits of search coverage. Exhausting a list of known live URLs does not establish that the domain contains no relevant resource. Unindexed pages, alternate paths, authentication boundaries, and incomplete crawling remain possible.
- **Suggested Fix:** Replace absolute negative language with bounded negative findings. Require documentation of the searched scope, discovery method, limitations, and retrieval time. Distinguish 'not found in the examined resources' from 'does not exist'.

### 8. [MEDIUM] `prerequisite_leap` @ Decomposing a question into answerable sub-questions
- **Claim / Passage:** "The refresher (ch00.it02). Every claim you collect goes in a ledger row with the claim, source URL, retrieval time and capture artifact. Each claim carries one status label: Confirmed, Inference, Speculation or Unverified."
- **Critique:** The unit assumes learners already understand evidence-ledger construction and the operational differences between four claim-status labels. The referenced prerequisite is not included in the supplied curriculum, and no concrete example explains when an observation becomes a confirmed claim rather than an inference.
- **Suggested Fix:** Provide a compact prerequisite recap with one example showing an observed fact, an inference drawn from it, an unsupported speculation, and an unverified claim. Explain that confirmation concerns evidentiary support and does not necessarily establish absolute truth.

### 9. [MEDIUM] `boundary_gap` @ Decomposing a question into answerable sub-questions
- **Claim / Passage:** "three independent authors, none primary"
- **Critique:** The curriculum uses agreement between three writeups as supporting evidence without establishing that their authors independently performed the investigation. Multiple writeups can reproduce the same original solution or rely on a shared source. Different authorship does not establish source independence.
- **Suggested Fix:** Explain the difference between author independence and evidentiary independence. Trace shared citations and copied solution paths, and identify the original artifact as the primary evidence wherever possible.

### 10. [MEDIUM] `technical_error` @ Decomposing a question into answerable sub-questions
- **Claim / Passage:** "two ledger rows from independent sources + confidence label written"
- **Critique:** The root stop condition requires two independent sources, but the plan does not define an independence test or establish that every answer form necessarily requires two sources. This can encourage artificial corroboration and treating two derivative reports as independent confirmation.
- **Suggested Fix:** Define independence in terms of distinct underlying evidence and provenance. Permit one authoritative primary artifact where appropriate, while explicitly marking corroboration limitations and confidence.

### 11. [MEDIUM] `prerequisite_leap` @ Decomposing a question into answerable sub-questions
- **Claim / Passage:** "Step 7. Only now choose tools, one per leaf. q2 and q4 use an archive of dated page copies ... q3 uses the HTTP status of a live URL."
- **Critique:** The explanation assumes learners understand archived snapshots, URL-path preservation, HTTP status codes, and the distinction between an archived resource and its current live counterpart. These concepts are essential to understanding the worked example but are not adequately introduced in this unit.
- **Suggested Fix:** Add a short explanation of archive timestamps, snapshot URLs, missing captures, archived redirects, and how to inspect an archived URL without confusing it with the current live resource. Briefly explain HTTP status codes before using them as decision criteria.

### 12. [MEDIUM] `boundary_gap` @ The Data Privacy Act boundary and passive collection
- **Claim / Passage:** "A DNS lookup your resolver forwards to the target's authoritative server reaches their infrastructure, so treat it as active-adjacent."
- **Critique:** The statement is presented as a general DNS behavior without explaining caching, recursive resolution, delegation, forwarding, or the possibility that a query is answered without contacting the authoritative server. The active-adjacent classification is a conservative operational convention, not a precise technical description of every DNS lookup.
- **Suggested Fix:** Explain that a recursive resolver may answer from cache or query authoritative infrastructure depending on the resolution path. Define the threat model and explicitly label active-adjacent as a conservative classification rather than a universal property of DNS lookups.

### 13. [MEDIUM] `boundary_gap` @ The Data Privacy Act boundary and passive collection
- **Claim / Passage:** "The gate below treats them as two separate checks, so passing one never excuses skipping the other."
- **Critique:** The gate combines legal safety and challenge authorization but does not adequately distinguish the permissions governing an organizer-controlled fictional environment from those governing real third-party services. A retired challenge does not automatically mean every associated domain, account, or external service is safe to contact.
- **Suggested Fix:** Require explicit identification of asset ownership and authorization boundaries. Clarify that retirement does not authorize interaction with third-party infrastructure or unrelated live services.

### 14. [LOW] `prerequisite_leap` @ The Data Privacy Act boundary and passive collection
- **Claim / Passage:** "You already know how to timebox and stop to re-triage (CTF 00), and how DNS, TLS and HTTP requests work."
- **Critique:** The unit assumes familiarity with three networking technologies without identifying the minimum prerequisite knowledge. A novice may know that DNS translates domain names but not understand authoritative servers, TLS certificates, or HTTP request visibility.
- **Suggested Fix:** Add a prerequisite checklist covering recursive and authoritative DNS, basic HTTP requests and responses, TLS certificates, and access logs. Include links or short refreshers for learners who cannot explain these concepts.

### 15. [LOW] `boundary_gap` @ The Data Privacy Act boundary and passive collection
- **Claim / Passage:** "The Data Privacy Act boundary and passive collection" appears twice as a section heading.
- **Critique:** The duplicated heading creates unnecessary structural ambiguity and may produce duplicate navigation entries or confusing chapter references.
- **Suggested Fix:** Remove the duplicate heading and retain one canonical unit title.

### 16. [MEDIUM] `boundary_gap` @ Curriculum completeness
- **Claim / Passage:** "The evidence ledger and claim-status labels" and "A reproducible, non-contacting collection environment" followed by "[Content not generated — job failed]".
- **Critique:** Two foundational units are explicitly missing. Their absence is particularly consequential because later chapters depend on evidence-ledger terminology, reproducibility, and a safe collection environment. The later material assumes knowledge that the supplied curriculum does not actually teach.
- **Suggested Fix:** Restore both units before approving the curriculum. Include a working evidence-ledger example, claim-status definitions, timestamp and artifact preservation procedures, and a reproducible environment setup with explicit network isolation and verification steps.
