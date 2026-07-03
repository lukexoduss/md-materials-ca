## Game Theory and Combinatorial Puzzle Solving

### Underlying Concept

Combinatorial game theory analyzes games with perfect information (both players see the full state), no chance elements (no dice/cards), and typically two players alternating moves until one cannot move. [Unverified] I do not have a confirmed source distinguishing every CTF-specific convention here, but this is the standard textbook definition of combinatorial games as commonly presented in algorithms coursework.

The central tool for CTF-relevant combinatorial games is the **Sprague-Grundy theorem**, which states that every position in an impartial game (both players have the same moves available from any given state) is equivalent to a single Nim-heap of some size, called its **Grundy number** or **nimber**. This number is computed as:

$$G(\text{position}) = \text{mex}\{G(\text{position}'): \text{position}' \text{ reachable in one move}\}$$

where $\text{mex}$ (minimum excludant) is the smallest non-negative integer not present in the given set. A position is a losing position for the player about to move (a "P-position") if and only if $G(\text{position}) = 0$.

For games composed of multiple independent sub-games played simultaneously (a very common CTF puzzle structure), the **Sprague-Grundy sum rule** states the Grundy number of the combined game equals the XOR of the Grundy numbers of each sub-game:

$$G(\text{combined}) = G_1 \oplus G_2 \oplus \dots \oplus G_k$$

This is the same XOR structure underlying the classical game of Nim, where a position with heap sizes $n_1, \dots, n_k$ is losing for the player to move if and only if $n_1 \oplus n_2 \oplus \dots \oplus n_k = 0$.

### What the Challenge Looks Like

- A networked service that lets you play a turn-based game (Nim, Chomp, Wythoff's game, custom variants) against a server, where winning or forcing a specific outcome yields the flag.
- Challenges framed as "prove you always win" or "find a strategy that beats the server N times in a row."
- Puzzles requiring you to compute an optimal first move against an adversarial or randomized opponent within a time limit, encouraging scripted/automated play rather than manual play.
- Minimax-style challenges (search-based) where the game tree is too large for brute-force full traversal, requiring pruning (alpha-beta) or memoization.
- Non-impartial games (players have different available moves, e.g., Chess-like structures) — these fall outside Sprague-Grundy and require direct minimax/backward-induction analysis instead.

### How to Recognize It

| Signal | Approach |
| --- | --- |
| Game is impartial (same moves for both players) and composed of independent piles/sub-games | Sprague-Grundy + XOR (Nim-style) |
| Game is small, single unified state space, adversarial | Minimax with memoization |
| Search space too large for full minimax | Alpha-beta pruning, or iterative deepening with a heuristic evaluation |
| You must play many rounds automatically against a networked opponent | Scripted client using `pwntools`/`sockets`, computing moves programmatically each round |
| Puzzle statement explicitly resembles a known named game (Nim, Chomp, Kayles, Wythoff's) | Look up or derive the known Grundy/P-position formula for that specific game before coding a general solver |

### Why It Works at a Low Level

**Backward induction** is the foundational technique: because the game tree is finite (games terminate, per the combinatorial game definition above), you can compute the outcome of terminal positions directly (a player who cannot move loses, by the standard "normal play convention"), then propagate outcomes backward — a position is winning for the player to move if *at least one* move leads to a losing position for the opponent, and losing if *all* moves lead to winning positions for the opponent.

$$\text{Position } P \text{ is a win for the mover} \iff \exists \text{ move to some } P' \text{ where } P' \text{ is a loss for its mover}$$

Computing this naively for every position is exponential in the branch factor and depth, so two optimizations dominate CTF-relevant solving:

1. **Memoization** — caching the win/loss (or Grundy number) result for each unique game state, since many different move sequences reach the same state (this is why the state must be hashable/comparable, and why state-space size — not move-sequence count — determines feasibility).
2. **Sprague-Grundy decomposition** — for impartial games built from independent sub-games, you never need to explore the *combined* state space at all; computing each sub-game's Grundy number independently and XORing them is exact and exponentially cheaper than full combined-tree search. [Inference] This exponential cost reduction follows directly from the mathematical structure of the sum rule; I have not independently benchmarked specific CTF challenge instances to confirm real-world timing differences.

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 300" font-family="monospace" font-size="13">
<text x="410" y="24" text-anchor="middle" font-size="15" font-weight="bold">Game Classification Path (svg_diagram)</text>
<rect x="320" y="50" width="180" height="50" rx="6" fill="#fde68a" stroke="#92400e" />
<text x="410" y="80" text-anchor="middle">Analyze game rules</text>
<line x1="410" y1="100" x2="410" y2="125" stroke="#333" stroke-width="2" marker-end="url(#a4)" />
<rect x="170" y="125" width="200" height="55" rx="6" fill="#bfdbfe" stroke="#1e3a8a" />
<text x="270" y="148" text-anchor="middle">Impartial + composed</text>
<text x="270" y="165" text-anchor="middle">of sub-games?</text>
<rect x="450" y="125" width="200" height="55" rx="6" fill="#bbf7d0" stroke="#065f46" />
<text x="550" y="148" text-anchor="middle">Single state,</text>
<text x="550" y="165" text-anchor="middle">adversarial, small?</text>
<line x1="410" y1="100" x2="270" y2="125" stroke="#333" stroke-width="2" marker-end="url(#a4)" />
<line x1="410" y1="100" x2="550" y2="125" stroke="#333" stroke-width="2" marker-end="url(#a4)" />
<rect x="60" y="220" width="220" height="55" rx="6" fill="#fecaca" stroke="#7f1d1d" />
<text x="170" y="242" text-anchor="middle">Sprague-Grundy per</text>
<text x="170" y="258" text-anchor="middle">sub-game, XOR sum</text>
<rect x="420" y="220" width="260" height="55" rx="6" fill="#ddd6fe" stroke="#4c1d95" />
<text x="550" y="242" text-anchor="middle">Minimax + memoization</text>
<text x="550" y="258" text-anchor="middle">(+ alpha-beta if large)</text>
<line x1="270" y1="180" x2="170" y2="220" stroke="#333" stroke-width="2" marker-end="url(#a4)" />
<line x1="550" y1="180" x2="550" y2="220" stroke="#333" stroke-width="2" marker-end="url(#a4)" />
</svg>

### Tools and Techniques

- **`functools.lru_cache` / manual dict memoization (Python)** — standard technique to cache computed Grundy numbers or win/loss outcomes for each visited game state, avoiding recomputation.
- **`pwntools`** — for scripting interaction with a networked game service: sending moves, parsing server responses, and looping through many automated rounds within a time limit.
- **Alpha-beta pruning** — an optimization over plain minimax that discards branches provably worse than an already-found alternative, reducing effective branching factor without changing the correctness of the result.
- **Known named-game formulas** — for well-studied games (Nim, Wythoff's game, Kayles, Chomp on specific board shapes), closed-form or known-table Grundy values exist and can be looked up rather than derived from scratch; recognizing the game's identity is often the actual "puzzle" in a CTF context.

### Worked Example: Nim Solver (Sprague-Grundy Sum Rule)

```python
def nim_optimal_move(heaps):
    """
    Given a list of heap sizes, compute the XOR-sum and return
    a winning move if one exists (standard Nim, normal play convention).
    """
    xor_sum = 0
    for h in heaps:
        xor_sum ^= h

    if xor_sum == 0:
        return None  # current position is a P-position (loss for mover) — no winning move exists

    # Find a heap where reducing it makes the XOR-sum zero
    for i, h in enumerate(heaps):
        target = h ^ xor_sum
        if target < h:
            new_heaps = heaps.copy()
            new_heaps[i] = target
            return i, target, new_heaps  # (heap index, new size, resulting state)

    return None  # should not occur if xor_sum != 0, per Nim theory
```

- `xor_sum` computes the Sprague-Grundy sum directly, since for standard Nim each heap's Grundy number equals its own size (a known, derivable result for single-heap Nim specifically — not a general property of all impartial games).
- If `xor_sum == 0`, the position is already losing for whoever moves next — no move can restore a winning position against optimal opposing play, per the theorem's win/loss characterization above.
- The search for `target < h` finds the specific heap reduction that zeroes the XOR-sum, which is the standard constructive method for finding a winning Nim move once you know one exists.

### Worked Example: Generic Minimax with Memoization

```python
from functools import lru_cache

@lru_cache(maxsize=None)
def solve(state):
    """
    state must be a hashable representation of the game position
    (e.g., a tuple), since lru_cache requires hashable arguments.
    Returns True if the player about to move can force a win.
    """
    if is_terminal(state):
        return False  # per normal play convention: player to move with no moves loses

    for move in get_moves(state):
        next_state = apply_move(state, move)
        if not solve(next_state):  # opponent loses from next_state -> current player wins
            return True

    return False  # every move leads to opponent winning -> current player loses
```

- `@lru_cache` requires `state` to be hashable — this is why game states are typically represented as tuples (immutable) rather than lists or dicts when using this pattern directly.
- The recursive structure directly implements the backward induction principle stated above: a position is winning if any reachable position is losing for the opponent.
- This approach becomes infeasible when the state space is too large to enumerate and cache exhaustively; at that point alpha-beta pruning with a bounded search depth and heuristic evaluation function becomes necessary, trading exactness for tractability. [Inference] The specific point at which memoized minimax becomes infeasible depends on available memory and time limits particular to each challenge; I cannot state a general threshold that applies universally.

**Key Points**

- The Sprague-Grundy theorem and its XOR sum rule apply specifically to *impartial* games composed of independent sub-games — this does not generalize to games where players have asymmetric move sets (e.g., most Chess-like or Checkers-like games), which require direct minimax analysis instead.
- Recognizing a challenge as a disguised instance of a well-known named game (Nim, Wythoff's, Kayles) can eliminate the need to derive game theory from first principles — checking known results is often faster than re-deriving them.
- I cannot verify in advance whether a given challenge's state space is small enough for exhaustive memoized minimax versus requiring pruning/heuristics — this depends entirely on the specific game's branching factor and depth, which varies per challenge.

**Related Topics**

- Miscellaneous/General — Scripting automated interaction with networked CTF services (`pwntools` socket handling)
- Miscellaneous/General — Logic puzzle solving with Z3 constraint modeling (for non-adversarial constraint puzzles)
- Reverse Engineering — Analyzing a compiled game server binary to extract exact win/loss rule implementation
- Miscellaneous/General — Time-boxed brute force vs. structural analysis tradeoffs in CTF problem solving