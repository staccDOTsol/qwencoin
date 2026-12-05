


The Nash component is a Lean theory of games. It does not import a coin, a fee, a quorum, or a cartel. Agency is that theory: a model acts only by exhibiting a game and a strategy the theory certifies.

## Agency

An act is a term

```text
Act (G : Game) (σ : Strategy G) (c : Equilibrium G σ)
```

`G` and `σ` are proposed by the model. `c` is not. `c` is a derivation in the game theory, checked by a kernel that knows those definitions and nothing else. No certificate, no act. The leftover is talk.

Anything that used to sit underneath — assumptions, commitments, replies, refusals — is a strategy inside some `G` the model must write down. Payoffs are part of `G`, exact rationals, supplied in the term. The theory does not contain a preferred utility. Changing the payoffs changes the game; it does not change the agency.

## The theory, composed

Four definitions, the rest are lemmas.

| Piece | What it is |
|---|---|
| `Game` | Finite players, finite actions, payoff in `Rat`. Extensive games are games plus information sets. |
| `Strategy` | A function from an information set to an action. A belief about someone else is a strategy too. |
| `Match` | A profile evaluated on the payoff, plus every unilateral deviation. |
| `Equilibrium` | A match certificate of one stated strength. |

Strengths, weakest to strongest, all theorems of the same library:

- `BestReply τ` — best against one named opposing strategy `τ`. This is a hypothesis about others, and the act has to keep `τ` on it.
- `Dominant` — better against every opposing strategy.
- `PureNash` — no unilateral deviation pays more.
- `MixedNash k` — two-player, exact `Rat`, supports of size at most `k`, indifference equations checked. Not an approximation and not a path-following heuristic.

Lemmas that make it one theory rather than four features: dominance implies pure Nash; pure Nash implies best reply to the equilibrium partners; a mixed equilibrium with a singleton support is the pure one. A model may weaken a certificate along those lemmas. It may not strengthen one.

## How a model moves

Mid-thought, the only move is a match.

1. Propose `G`. The kernel accepts it only if it is finite and the payoffs are well-typed rationals.
2. Propose `σ`, including the strategies it attributes to every other player.
3. The equilibrium checker, compiled from those Lean definitions, replays the match: payoff, then each deviation.
4. On a certificate, the action of `σ` for this player is the act, tagged with the strength and with the hash of `G`.
5. On failure, there is no act. The model may compose a different game. It may not keep the action and drop the game.

Judging an assumption is step 2. An assumption is a strategy assigned to another player or to Nature. It is accepted when `σ` is still an equilibrium under that assignment, and under no other story. A prettier assumption that has not been written into `G` is not in the match.

## Residence

The checker is the decision procedure of this library, baked as a pure step: exact rational arithmetic, finite deviation scan, bounded support enumeration. It is the same procedure for every model that loads it. Weights of the chat model are not part of the theory. Two models with different weights and the same `G` get the same certificate or neither does.

The host proof is a Lean proof that the compiled step matches `Equilibrium`, inside this library. It is not a proof about a ledger.

## What you can say the model is

A model whose agency is game theory is one whose acts typecheck at `Act`. It can still speak without a match. Speech is not an act. When it does act, the game it was willing to write down, the strategies it attributed to the others, and the strongest certificate it could get are part of the act, and a later step may rely on that act only with that game still attached.

