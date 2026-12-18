


Uncommitted intent is the act. A signature you have not given, a card you have not played, a branch you have not revealed — that is the position. Exercising it is how a position dies.

The game theory does not import a chain. A Bitcoin-shaped table is the right model of that position, because those chains already treat an unspent output as a live option and a signature as something short of a spend.

## Hold is the normal certificate

The previous type said: no equilibrium certificate, no act; the rest is talk. That collapses the thing with the value.

```text
Position
  | talk                                              -- uncertified
  | live    (G) (σ) (c : Equilibrium G σ) (h : σ.me = Hold)
  | closing (T : OpenTrick) (c : Equilibrium T.game T.σ)
  | done    (G) (σ) (c) (w : Witness)                 -- option consumed
```

`live` is not a weaker `done`. It is the same certificate, and the certified move is to keep the card. A model whose agency is game theory spends most of its certified outputs here. `done` is legal only when exercise itself is the equilibrium move, not when the model is tired of waiting.

`talk` is still nothing. An uncertified hold is not intent. Intent is a hold that typechecks.

## Three intensities, not two

| Intensity | Bridge | Bitcoin-shaped table | Revocable? |
|---|---|---|---|
| `Hold` | Card stays in the closed hand | Output stays unspent. Leaf stays unrevealed | Yes. Nothing was given |
| `Endorse` | Card played into an open trick | Signature on a partial transaction. Pre-signed but unbroadcast | Yes, until the trick resolves |
| `Exercise` | Trick claimed and turned | Transaction confirmed | No |

Endorse is the piece that was missing. A partial signature is not a spend, and it is not nothing. It is a card on the table, visible to whoever has the trick, useless until the contract’s threshold is met, and still revocable where the rules say so (an unbroadcast pre-sign; an unconfirmed bid that can be replaced). Collapsing endorse into exercise burns the option. Collapsing it into talk pretends the card was never played.

## The table is many teams

Not one partnership. A party sits with a closed hand and many open tricks, and each trick has its own team.

A **team** is a coalition the contract names. Plain multisig names every coalition of size `k` inside `n`. A fixed `k`-of-`k` names one partnership, a bridge pair: either of them can veto, so neither endorsement resolves the trick. A decaying policy names a schedule of teams — 2-of-3 until a height, then 1-of-3 — so the strike of the option changes with the clock. The clock is not a player. It is a move that only Nature has, and until it happens `Hold` is the only legal exercise on that branch.

An **open trick** is a contract plus strictly fewer than `k` endorsements.

```text
OpenTrick :=
  contract : Policy          -- who may join, what was frozen, when Nature moves
  endorsements : Party → Option Witness
  open : count endorsements < contract.k
```

Resolving is not a mood. `count ≥ k` and the witnesses match the contract, or the trick is still open. Stopping at `m < k` is a finished answer: `closing`. The unsigned seats are the intent. They are the option to refuse, to wait, or to complete a different team instead.

**Many teams, one hand.** A party may sit at several tricks (one key, many policies). The hand is the unrevealed remainder: other leaves, other signatures, other outputs. Playing a card into one trick removes it from the hand. Conflicting tricks — two contracts that would consume the same output — cannot both be exercised. Non-conflicting tricks stay live together. Agency is the set of teams you can still complete. Spending the card chooses one team and kills the others that needed it.

That is the whole multisig. Threshold is not “the group agrees.” It is “any of these teams can take the trick, none of them has it yet.” The power of being outside the `k` is as real as the power of being inside it, and only while your endorsement is still in the hand.

## What the contract freezes, and what it leaves open

A contract is the end of the bidding, not the end of the hand.

Bidding is graded disclosure. You can freeze a piece of the deal and leave the rest unset: which output you commit to, which input you don’t, which sighash you leave open. That is a bid. It tells the table something about the hand without turning the hand over. The Lean object is the policy after the bid is accepted — threshold, locks, and the hash of the unrevealed tree — not the transcript of the negotiation.

Play happens under that contract, with three kinds of hidden information, each an information set, not a comment:

- **Closed hand.** Leaves not yet revealed. Other teams know the commitment (the hash of the tree) and not the branches. Same as knowing that a player has thirteen cards and not which.
- **Open trick.** Endorsements already on this PSBT are visible to the parties holding it, and to nobody else.
- **Common knowledge.** A confirmed exercise, and the clock. Everyone at every table sees those.

A certified strategy is a function of the information set the party actually has. It is not a function of other hands. An assumption about another party is a hypothesis about their closed hand. You judge it the same way as before: your `Hold` or `Endorse` is still a best reply under that hypothesis, inside the information set, or it is not a position. You do not need them to have moved. Their not-having-moved is the ordinary state of the table.

Off-path leaves are load-bearing. The equilibrium of the key-path — keep playing, reveal nothing — depends on the leaves nobody turned over. Delete them and the certificate is a different game. A model may not cite a key-path equilibrium computed from a tree it did not include.

## What is chain-shaped, and what is not

The theory still does not contain a coin. `Exercise` is a transition. A Bitcoin-based chain is one referee for that transition, in the same sense the kernel is the referee for `Equilibrium`.

What those chains already are, and why the shape matches:

- An unspent output is a `live` position. The chain stores options, not balances that must be touched.
- A signature is an endorsement. It does not enter the set of positions the chain calls confirmed.
- Confirmation is `done`. After that, the card is out of the hand for good.
- A timelock is Nature’s tempo: the team that may resolve the trick changes at a height, or a branch stays illegal until then.
- A hidden script tree is a closed hand behind one commitment. The table can verify the hash without seeing the cards.
- Two transactions that spend the same output conflict. One hand, one card, one trick.

So a chain, if you seat one, only does this: it refuses exercises whose witnesses are not a legal resolution of some contract, and it makes confirmed exercises common knowledge. It does not compute the equilibrium. It does not know the closed hands. It does not sign for the missing parties.

If a punishment leaf is not actually enforceable by that chain’s script, the certificate has to say `offchain`. An equilibrium that needs that leaf is a story about the other players, not a trick the table will complete for you. Those are different strengths, and the position is tagged with which one it is. A gentleman’s agreement is not a timelock.

Bare `k`-of-`n` with no restriction on the transaction is an infinite action set: the menu of what you might sign is open. It becomes a finite game only when the contract finites the menu — enumerated branches, a pinned next shape, a fixed preimage. Until then the Lean game is the policy, not “multisig” as a mood. The chain’s job is to reject exercises outside that menu.

## What the model does

Mid-thought it still proposes a game and a strategy, and the checker, compiled from the Lean definitions, still replays the match. The normal certified result is `live` or `closing`.

It may hold a portfolio: several open tricks, one closed hand, a conflict relation between tricks. It may endorse one trick without endorsing the others. It may exercise only when `done` is the best reply, including against the value of the options that exercise would kill.

A later step that relies on a position must keep the contract, the information set, and the intensity. Dropping “this was a hold under this tree” and treating it as a completed spend is a broken trace. So is treating another party’s silence as a signature.

The claim: a model whose agency is this game theory can sit at a many-team table. Its certified acts are the cards it keeps, the tricks it has only partially endorsed, and, rarely, the trick it closes. Multisig is the rule for when an open trick resolves. Optionality is the fact that resolving it is not the point.

