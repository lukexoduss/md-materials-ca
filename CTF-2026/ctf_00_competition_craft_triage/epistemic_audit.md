# Epistemic Curriculum Audit: CTF 00 — Competition Craft & Triage

> [!danger] Verdict: `FAIL` (confidence: 0.98)
> Author: `claude` | Critic: `chatgpt` | Checked: `2026-12-04T05:30:23.436073+00:00`

## Executive Summary

The curriculum has generally correct arithmetic, accessible explanations, and useful novice-oriented exercises. However, its central probability-estimation methodology contains unsupported statistical assumptions, misleading claims about probability-grid resolution, and category cues that can systematically distort team-specific success estimates. These are substantive instructional defects because subsequent expected-value rankings depend directly on the accuracy of these estimates. The supplied curriculum also ends mid-section, so the remainder cannot be audited.

## Findings

### 1. [HIGH] `technical_error` @ Estimating p from Base Rates — Abstract Rule
- **Claim / Passage:** Each step roughly doubles the odds of the one below, so moving one step is the smallest change that could flip a decision.
- **Critique:** The probability grid does not consistently double either probability or odds. Its successive probability ratios are 2, 2.5, 2, and 1.5. More importantly, the claim that one grid step is the smallest change capable of flipping a decision is mathematically unjustified. Even a much smaller probability change can reverse the ranking when two challenges have nearly identical expected rates. The curriculum later relies on this claim to justify discarding finer estimates.
- **Suggested Fix:** Replace the doubling claim with: 'The grid provides five deliberately coarse estimation categories. Adjacent categories represent meaningful estimation changes, but the decision impact depends on how close competing challenge rates are.' Explicitly distinguish probability ratios from odds ratios. Remove the assertion that smaller changes cannot flip decisions.

### 2. [HIGH] `misconception` @ Estimating p from Base Rates — Conceptual Why + Worked Example
- **Claim / Passage:** The solve fraction mixes teams that solve dozens of challenges with teams that solve one, and no actual team is 'average'.
- **Critique:** This explanation incorrectly characterizes the statistical problem. An aggregate solve fraction is not inherently invalid because individual teams have different abilities. The actual problem is that the observed fraction is an unconditional population frequency, not necessarily the probability that a particular team will solve a particular challenge. It also does not establish the probability of success conditional on making a serious attempt. Teams may never have attempted the challenge, and team participation, experience, challenge exposure, and available time differ.
- **Suggested Fix:** Explain that solves divided by participating teams is a population-level historical frequency, not a directly measured individual success probability. Distinguish the probability of a team solving a challenge after attempting it from the proportion of all participating teams that eventually solved it. Present the solve fraction as a rough difficulty signal rather than a statistically calibrated estimate of team success.

### 3. [HIGH] `technical_error` @ Estimating p from Base Rates — Cue you read
- **Claim / Passage:** Source provided: you receive the service's code | +1, but only if other challenges on the board lack code.
- **Critique:** The proposed adjustment assumes that receiving source code automatically gives the team a comparative advantage. This does not follow from the presence of source code or from other challenges lacking it. The adjustment should depend on the team's actual ability to understand and exploit the supplied code. Furthermore, comparing different challenges with different artifacts does not establish that source availability increases this team's relative success probability by exactly one grid step.
- **Suggested Fix:** Make the adjustment conditional on demonstrated team capability. For example: 'Source code provided: consider +1 if your team has relevant source-code analysis experience and this advantage is meaningful relative to the field.' Otherwise, retain the base estimate. Explain that one grid step is a heuristic, not a measured statistical effect.

### 4. [HIGH] `technical_error` @ Estimating p from Base Rates — Cue you read
- **Claim / Passage:** Custom protocol: the service speaks its own message format, not web pages | −1.
- **Critique:** A custom protocol does not automatically justify decreasing the team's probability estimate. The difficulty of the protocol may already be reflected in the observed solve fraction. Applying another downward adjustment can double-count the same difficulty. The adjustment also assumes that the team's familiarity is below the field's familiarity, which has not been established.
- **Suggested Fix:** Change the cue to a team-relative adjustment: 'Custom protocol: consider −1 if your team lacks experience with the protocol and has no reusable tooling. Do not apply an adjustment merely because the protocol is unfamiliar in general; the baseline solve fraction already reflects the field's experience.'

### 5. [HIGH] `technical_error` @ Estimating p from Base Rates — Worked Example A: LOG4J2
- **Claim / Passage:** If nearly all 43 LOG4J2 solvers also solved LOG4J (an assumption I did not check) [Inference], then about 43 ÷ 105 ≈ 0.41 of LOG4J solvers went on to solve LOG4J2.
- **Critique:** The conditional estimate is presented using an unverified assumption about overlap between two sets of teams. The fact that 105 teams solved LOG4J and 43 solved LOG4J2 does not establish that the 43 teams belong to the first group. The overlap could be substantially smaller. Consequently, 43/105 is not a verified conditional solve fraction. The subsequent explanation also uses this speculative figure to justify team-specific probability adjustments.
- **Suggested Fix:** Explicitly distinguish the known counts from the unknown intersection. Write: 'If all 43 LOG4J2 solvers also solved LOG4J, the conditional fraction would be 43/105. Without team-level overlap data, the actual conditional fraction cannot be determined.' Do not use this hypothetical fraction as evidence for the probability adjustment.

### 6. [HIGH] `technical_error` @ Estimating p from Base Rates — The wrong hypothesis, and the evidence that kills it
- **Claim / Passage:** The first-place team scored 7,580 points. Since 7580 ÷ 218 ≈ 35, that is the equivalent of about 35 LOG4J2-sized scores, while hundreds of teams scored far less. The 0.113 averages teams whose personal p is near 1 with teams whose p is near 0.
- **Critique:** The leaderboard's total score does not establish that individual teams have probabilities near 1 or near 0 for this particular challenge. A team can achieve a high total score by solving many unrelated challenges without having a high probability of solving LOG4J2. The division by 218 is merely a points equivalence, not evidence of 35 LOG4J2-sized successful attempts. The passage confuses overall competition performance with challenge-specific solving ability.
- **Suggested Fix:** Remove the inference about teams having personal probabilities near 1 or 0. Explain instead that aggregate solve counts conceal differences in team capability and challenge exposure. Use actual team-level historical performance, relevant category experience, or verified prerequisite completion to justify team-specific adjustments.

### 7. [HIGH] `boundary_gap` @ Expected Value and Points per Hour — Conceptual Why + Worked Example
- **Claim / Passage:** rate (EV per hour) = EV × 60 / minutes
- **Critique:** The equation assumes that the estimated minutes represent the time consumed by a serious attempt regardless of whether it succeeds. It also assumes that p is the probability of earning the full stated points within that attempt and that attempts can be compared using a consistent time basis. Real CTF attempts can have variable durations, partial progress, shared discoveries, and dependencies between challenges. The curriculum does not establish these assumptions before teaching the rate as the primary decision metric.
- **Suggested Fix:** Add an explicit assumptions paragraph: 'For this introductory model, assume each attempt takes approximately the estimated time, success awards the full points, failure awards zero, and challenges are sufficiently independent for separate estimates to be useful. This is a planning approximation, not a guarantee of actual points per hour.' Introduce variable completion times and shared dependencies as limitations.

### 8. [MEDIUM] `technical_error` @ Estimating p from Base Rates — Worked Example A: LOG4J2
- **Claim / Passage:** Between LOG4J2 for Team Y and HORKOS, the rates (0.09 vs 0.076) are within a factor of 2, which is a tie.
- **Critique:** The arithmetic is correct, but the decision rule is inconsistent with the earlier ranking methodology. Being within a factor of two does not mathematically establish that two options are equivalent or tied. It is a discretionary tolerance that should account for estimation uncertainty. Moreover, the two rates use assumed completion times that are not calibrated.
- **Suggested Fix:** Label this as a practical tie-breaking convention rather than a mathematical equivalence. State that when estimated rates are within a factor of two, the ranking is unreliable enough to justify considering time-to-first-observation, team fit, and information gained. Clarify that the factor-of-two threshold is a heuristic requiring later calibration.

### 9. [MEDIUM] `prerequisite_leap` @ Estimating p from Base Rates — Abstract Rule
- **Claim / Passage:** Between 0.1 and 0.25 the halfway point is √(0.1 × 0.25) ≈ 0.158, not 0.175.
- **Critique:** The geometric midpoint is introduced without explaining logarithmic spacing or why multiplicative distance is preferable to ordinary numerical distance. A novice who understands multiplication and division, as established in the preceding unit, may not understand why the geometric mean is used instead of the arithmetic mean. The concept is also unnecessary unless the curriculum explains its practical decision-making benefit.
- **Suggested Fix:** Add a short explanation: 'Because the grid represents multiplicative changes, we choose the boundary where the two neighboring values are equally far apart by ratio. That boundary is the square root of their product.' Include one simple numerical demonstration and explicitly state that learners do not need to calculate these boundaries during live triage.

### 10. [MEDIUM] `boundary_gap` @ Estimating p from Base Rates — Conceptual Why + Worked Example
- **Claim / Passage:** Cue: a feature of this challenge's statement that tells you your team sits above or below the field's average.
- **Critique:** The curriculum does not explain how to handle conflicting cues. It also does not establish whether multiple cues can be combined, whether the same underlying advantage can appear in multiple cues, or whether the one-step cap prevents double-counting. Although the flowchart mentions that cues can cancel, the actual procedure for determining cancellation is unspecified.
- **Suggested Fix:** Add a concrete rule: identify the team's strongest relevant advantage or disadvantage, avoid counting the same underlying evidence twice, and apply no more than one net adjustment unless independent evidence justifies a different estimate. Include a conflicting-cues example and an explicit no-adjustment case.

### 11. [MEDIUM] `misconception` @ Expected Value and Points per Hour — Ceiling Shortcut
- **Claim / Passage:** For C, 300 ÷ 4 = 75/h, which is already below A's 90/h, so no value of p rescues C.
- **Critique:** The ceiling shortcut is valid only when the comparison card's rate is a reliable opportunity-cost benchmark and the estimated durations are comparable. The curriculum presents the result as an unconditional elimination rule. In practice, the competing card's rate may change after new information, and the challenge may have informational value for other challenges or unlock dependent work.
- **Suggested Fix:** Qualify the shortcut: it can eliminate a challenge under the current independent-challenge, fixed-time model when its maximum possible rate is below the best available alternative. Explain that dependencies, unlocks, and information value can invalidate the simple comparison.

### 12. [MEDIUM] `boundary_gap` @ Expected Value and Points per Hour — Boundary Conditions & Failure Modes
- **Claim / Passage:** Tiny cards inflate rate | A 1-minute card shows a huge rate | There are few of them. Take them, then re-rank.
- **Critique:** The response does not distinguish a genuinely short challenge from a misleadingly short initial estimate. It also overlooks fixed overhead, including reading the statement, environment setup, submitting the flag, switching tasks, and coordinating with teammates. A one-minute solving estimate does not necessarily mean a one-minute total commitment.
- **Suggested Fix:** Explain that minutes should include realistic end-to-end attempt overhead, not just the estimated technical solving time. Add an example where a nominally one-minute challenge takes five minutes after setup and submission overhead.

### 13. [MEDIUM] `boundary_gap` @ Expected Value and Points per Hour — Opportunity Cost
- **Claim / Passage:** The opportunity cost of that hour is the rate of the best card you skipped. A card is worth starting only if its rate beats what that hour would have earned elsewhere.
- **Critique:** This rule assumes that challenge work can be divided and allocated independently in interchangeable time blocks. CTF challenges can have setup costs, prerequisite relationships, information spillovers, and different team-member specializations. Additionally, the curriculum later introduces a four-person allocation, but this introductory definition does not distinguish individual-hour productivity from aggregate team-hour productivity.
- **Suggested Fix:** Clarify that the comparison is an introductory approximation for independent tasks. Define person-hours separately from elapsed team time and explain that parallel work, specialization, shared discoveries, and prerequisites require adjustments to the simple rate-ranking model.

### 14. [LOW] `prerequisite_leap` @ Estimating p from Base Rates — Advance Organizer
- **Claim / Passage:** Solve fraction f: the number of teams that solved a challenge divided by the number of teams on the board. f = solves ÷ teams.
- **Critique:** The definition assumes the learner understands what the denominator represents. In archived competition scoreboards, the displayed number of teams may represent registered teams, teams with at least one score, or another competition-specific population. These denominators are not necessarily interchangeable.
- **Suggested Fix:** Define the denominator explicitly as the population represented by the scoreboard's team count. Tell learners to verify what that count means and to avoid comparing solve fractions across competitions with different participation and counting conventions.
