/-
  p4i_invariants.lean — Lean 4 Formal Specification Skeleton for `p4i/v2`
  Conservation, Bond Solvency, Identity Separation, Monotonic Lifecycle, and
  Buyer Fraud-Refund Invariants (`cascades-lean` style, pure core Lean 4 Int/Nat).

  Mirrors the 6 compiled exact-integer runtime theorems in `lean_p4i_invariants.py`:
    1. `exact_escrow_bond_zero_sum`
    2. `non_negative_account_and_bond_balances`
    3. `bond_solvency_bound`
    4. `distinct_role_identity_set`
    5. `monotonic_phase_transition`
    6. `buyer_full_refund_on_proven_fraud`

  Scope & Candor Notice:
    Experimental, unaudited open-source mathematical specification skeleton.
    Valid cryptographic signatures prove key possession only, not distinct human
    operators, and public addresses do not prove real-world identity.
-/

namespace P4I

-- ============================================================================
-- 1. Core Exact-Integer List & Set Predicates (Zero Floats)
-- ============================================================================

def listSum : List Int → Int
  | [] => 0
  | x :: xs => x + listSum xs

def allNonNeg (xs : List Int) : Prop :=
  ∀ x, x ∈ xs → (0 : Int) ≤ x

def allNonEmpty (xs : List String) : Prop :=
  xs ≠ [] ∧ ∀ s, s ∈ xs → s ≠ ""

def allDistinct : List String → Prop
  | [] => True
  | x :: xs => x ∉ xs ∧ allDistinct xs

theorem listSum_nonneg : ∀ (xs : List Int), allNonNeg xs → (0 : Int) ≤ listSum xs
  | [], _ => by
      simp [listSum]
  | x :: xs, h => by
      have hx : (0 : Int) ≤ x := h x (by simp)
      have hxs : allNonNeg xs := fun y hy => h y (by simp [hy])
      have htail : (0 : Int) ≤ listSum xs := listSum_nonneg xs hxs
      simp [listSum]
      omega

-- ============================================================================
-- 2. Lifecycle Phases & Monotonic Transition Relation (`p4i/v2`)
-- ============================================================================

inductive Phase where
  | created : Phase
  | commit  : Phase
  | reveal  : Phase
  | reexec  : Phase
  | dispute : Phase
  | settle  : Phase
  deriving DecidableEq, Repr

def Phase.rank : Phase → Nat
  | .created => 0
  | .commit  => 1
  | .reveal  => 2
  | .reexec  => 3
  | .dispute => 4
  | .settle  => 5

inductive ValidStep : Phase → Phase → Prop where
  | created_to_commit : ValidStep .created .commit
  | commit_to_reveal  : ValidStep .commit  .reveal
  | reveal_to_reexec  : ValidStep .reveal  .reexec
  | reexec_to_dispute : ValidStep .reexec  .dispute
  | reexec_to_settle  : ValidStep .reexec  .settle
  | dispute_to_settle : ValidStep .dispute .settle

theorem settle_is_terminal (p : Phase) : ¬ ValidStep Phase.settle p := by
  intro h
  cases h

theorem validStep_strictly_monotonic {p1 p2 : Phase} (h : ValidStep p1 p2) :
    p1.rank < p2.rank ∧ p1 ≠ Phase.settle := by
  cases h <;> decide

-- ============================================================================
-- 3. Role Identities, Closed-System Ledger State & Transition Receipts
-- ============================================================================

structure IdentitySet where
  worker      : String
  verifier    : String
  tiebreakers : List String
  challenger  : Option String := none
  deriving Repr

def IdentitySet.corePubkeys (ids : IdentitySet) : List String :=
  ids.worker :: ids.verifier :: ids.tiebreakers

structure LedgerState where
  phase           : Phase
  phaseSeq        : Nat
  buyerBalance    : Int
  workerBalance   : Int
  verifierBalance : Int
  challengerBal   : Int
  tiebreakerBals  : List Int
  escrow          : Int
  initialEscrow   : Int
  workerBond      : Int
  verifierBond    : Int
  challengerBond  : Int
  tiebreakerBonds : List Int
  burned          : Int
  deriving Repr

def LedgerState.balances (s : LedgerState) : List Int :=
  s.buyerBalance :: s.workerBalance :: s.verifierBalance :: s.challengerBal :: s.tiebreakerBals

def LedgerState.bondsList (s : LedgerState) : List Int :=
  s.workerBond :: s.verifierBond :: s.challengerBond :: s.tiebreakerBonds

def LedgerState.totalSupply (s : LedgerState) : Int :=
  listSum s.balances + s.escrow + listSum s.bondsList + s.burned

structure TransitionReceipt where
  before                : LedgerState
  after                 : LedgerState
  ids                   : IdentitySet
  workerSlash           : Int
  verifierSlash         : Int
  challengerSlash       : Int
  buyerRefund           : Int
  workerBountyPaid      : Int
  verifierBountyPaid    : Int
  challengerBounty      : Int
  tiebreakerPayouts     : List Int
  workerVindicationComp : Int
  fraudProven           : Bool
  committeeSize         : Nat
  fraudVotes            : Nat
  deriving Repr

def TransitionReceipt.totalSlash (tx : TransitionReceipt) : Int :=
  tx.workerSlash + tx.verifierSlash + tx.challengerSlash

def TransitionReceipt.supplyDrift (tx : TransitionReceipt) : Int :=
  tx.after.totalSupply - tx.before.totalSupply

-- ============================================================================
-- 4. The 6 Core `p4i/v2` Formal Invariant Definitions
-- ============================================================================

/-- Invariant 1: Exact escrow + bond + balance + burn zero-sum conservation. -/
def Invariant1_ZeroSumConservation (tx : TransitionReceipt) : Prop :=
  tx.supplyDrift = 0 ∧
  tx.after.burned ≥ tx.before.burned ∧
  tx.challengerBounty + listSum tx.tiebreakerPayouts + tx.workerVindicationComp +
    (tx.after.burned - tx.before.burned) = tx.totalSlash

/-- Invariant 2: Non-negative account, bond, escrow, burn, and payout balances. -/
def Invariant2_NonNegativeBalances (tx : TransitionReceipt) : Prop :=
  allNonNeg tx.before.balances ∧
  allNonNeg tx.after.balances ∧
  allNonNeg tx.before.bondsList ∧
  allNonNeg tx.after.bondsList ∧
  0 ≤ tx.before.escrow ∧
  0 ≤ tx.after.escrow ∧
  0 ≤ tx.before.burned ∧
  0 ≤ tx.after.burned ∧
  0 ≤ tx.buyerRefund ∧
  0 ≤ tx.challengerBounty ∧
  0 ≤ tx.workerVindicationComp ∧
  allNonNeg tx.tiebreakerPayouts

/-- Invariant 3: Per-actor and aggregate bond solvency (`bond >= slash_amount`). -/
def Invariant3_BondSolvency (tx : TransitionReceipt) : Prop :=
  0 ≤ tx.workerSlash ∧
  0 ≤ tx.verifierSlash ∧
  0 ≤ tx.challengerSlash ∧
  tx.workerSlash ≤ tx.before.workerBond ∧
  tx.verifierSlash ≤ tx.before.verifierBond ∧
  tx.challengerSlash ≤ tx.before.challengerBond ∧
  tx.after.workerBond = tx.before.workerBond - tx.workerSlash ∧
  tx.after.verifierBond = tx.before.verifierBond - tx.verifierSlash ∧
  (tx.after.phase = Phase.settle → tx.after.challengerBond = 0)

/-- Invariant 4: Distinct non-empty worker, verifier, and tie-breaker identity set. -/
def Invariant4_DistinctIdentities (ids : IdentitySet) : Prop :=
  allNonEmpty ids.corePubkeys ∧
  allDistinct ids.corePubkeys ∧
  (∀ c, ids.challenger = some c →
    c ≠ "" ∧ c ≠ ids.worker ∧ c ∉ ids.tiebreakers)

/-- Invariant 5: Strict monotonic commit -> reveal -> reexec -> [dispute ->] settle. -/
def Invariant5_MonotonicLifecycle (tx : TransitionReceipt) : Prop :=
  ValidStep tx.before.phase tx.after.phase ∧
  tx.before.phaseSeq < tx.after.phaseSeq

/-- Invariant 6: 100% buyer escrow refund guarantee on proven fraud. -/
def Invariant6_BuyerFullRefundOnFraud (tx : TransitionReceipt) : Prop :=
  tx.after.phase = Phase.settle →
  tx.fraudProven = true →
    tx.after.escrow = 0 ∧
    tx.buyerRefund = tx.before.initialEscrow ∧
    tx.after.buyerBalance = tx.before.buyerBalance + tx.before.initialEscrow ∧
    tx.workerBountyPaid = 0 ∧
    0 < tx.totalSlash ∧
    (0 < tx.committeeSize → 3 * tx.fraudVotes ≥ 2 * tx.committeeSize)

/-- Master bundle combining all 6 core `p4i/v2` invariants. -/
structure P4IAllInvariants (tx : TransitionReceipt) : Prop where
  inv1 : Invariant1_ZeroSumConservation tx
  inv2 : Invariant2_NonNegativeBalances tx
  inv3 : Invariant3_BondSolvency tx
  inv4 : Invariant4_DistinctIdentities tx.ids
  inv5 : Invariant5_MonotonicLifecycle tx
  inv6 : Invariant6_BuyerFullRefundOnFraud tx

-- ============================================================================
-- 5. Core Formal Theorems (1-to-1 Bridge with `lean_p4i_invariants.py`)
-- ============================================================================

/-- Theorem 1 (`P4I.Conservation.exact_escrow_bond_zero_sum`):
    Zero supply drift entails exact closed-system satoshi conservation and
    zero-leak slash distribution. -/
theorem exact_escrow_bond_zero_sum
    (tx : TransitionReceipt)
    (h : Invariant1_ZeroSumConservation tx) :
    tx.after.totalSupply = tx.before.totalSupply ∧
    tx.supplyDrift = 0 ∧
    tx.challengerBounty + listSum tx.tiebreakerPayouts + tx.workerVindicationComp +
      (tx.after.burned - tx.before.burned) = tx.totalSlash := by
  rcases h with ⟨hdrift, _, hslash⟩
  refine ⟨?_, hdrift, hslash⟩
  unfold TransitionReceipt.supplyDrift at hdrift
  omega

/-- Algebraic lemma: honest settlement moving `wPay + vPay = escrow` from escrow
    to worker and verifier produces `supplyDrift = 0`. -/
theorem honest_settle_zero_drift
    (bBal wBal vBal cBal tbSum escrow bondSum burned wPay vPay : Int)
    (hesc : wPay + vPay = escrow) :
    ((bBal + (wBal + wPay) + (vBal + vPay) + cBal + tbSum) + 0 + bondSum + burned) -
    ((bBal + wBal + vBal + cBal + tbSum) + escrow + bondSum + burned) = 0 := by
  omega

/-- Algebraic lemma: proven-fraud settlement refunding 100% of `escrow` to buyer
    and partitioning `totalSlash = cBounty + tbTotal + burnDelta` yields `supplyDrift = 0`. -/
theorem fraud_slash_zero_drift
    (bBal wBal vBal cBal tbSum escrow wBond vBond cBond tbBonds burned
     wSlash vSlash cBounty tbTotal burnDelta : Int)
    (hpart : cBounty + tbTotal + burnDelta = wSlash + vSlash) :
    (((bBal + escrow) + wBal + vBal + (cBal + cBond + cBounty) + (tbSum + tbTotal)) +
      0 + ((wBond - wSlash) + (vBond - vSlash) + 0 + tbBonds) + (burned + burnDelta)) -
    ((bBal + wBal + vBal + cBal + tbSum) +
      escrow + (wBond + vBond + cBond + tbBonds) + burned) = 0 := by
  omega

/-- Theorem 2 (`P4I.Balances.non_negative_account_and_bond_balances`):
    Non-negative balances, bonds, escrow, and burn sink imply non-negative total supply. -/
theorem non_negative_account_and_bond_balances
    (tx : TransitionReceipt)
    (h : Invariant2_NonNegativeBalances tx) :
    0 ≤ tx.before.totalSupply ∧ 0 ≤ tx.after.totalSupply := by
  rcases h with ⟨hb0, hb1, hbo0, hbo1, he0, he1, hbu0, hbu1, _⟩
  have s0 : 0 ≤ listSum tx.before.balances := listSum_nonneg _ hb0
  have s1 : 0 ≤ listSum tx.after.balances := listSum_nonneg _ hb1
  have b0 : 0 ≤ listSum tx.before.bondsList := listSum_nonneg _ hbo0
  have b1 : 0 ≤ listSum tx.after.bondsList := listSum_nonneg _ hbo1
  unfold LedgerState.totalSupply
  constructor <;> omega

/-- Theorem 3 (`P4I.Slashing.bond_solvency_bound`):
    Per-actor bond solvency guarantees non-negative post-slash bonds and
    aggregate slash bounded by total staked bonds. -/
theorem bond_solvency_bound
    (tx : TransitionReceipt)
    (h3 : Invariant3_BondSolvency tx)
    (htb : allNonNeg tx.before.tiebreakerBonds) :
    0 ≤ tx.after.workerBond ∧
    0 ≤ tx.after.verifierBond ∧
    tx.totalSlash ≤ listSum tx.before.bondsList := by
  rcases h3 with ⟨_, _, _, hwle, hvle, hcle, hwa, hva, _⟩
  have htbSum : 0 ≤ listSum tx.before.tiebreakerBonds := listSum_nonneg _ htb
  unfold TransitionReceipt.totalSlash LedgerState.bondsList listSum
  refine ⟨?_, ?_, ?_⟩ <;> omega

/-- Theorem 4 (`P4I.Identity.distinct_role_identity_set`):
    Distinct core role pubkeys guarantee worker != verifier, neither is a
    tie-breaker, and all tie-breaker pubkeys are pairwise distinct. -/
theorem distinct_role_identity_set
    (ids : IdentitySet)
    (h : Invariant4_DistinctIdentities ids) :
    ids.worker ≠ ids.verifier ∧
    ids.worker ∉ ids.tiebreakers ∧
    ids.verifier ∉ ids.tiebreakers ∧
    allDistinct ids.tiebreakers := by
  rcases h with ⟨_, hdist, _⟩
  unfold IdentitySet.corePubkeys at hdist
  simp [allDistinct] at hdist
  rcases hdist with ⟨⟨hwv, hwtb⟩, hvtb, htb⟩
  exact ⟨hwv, hwtb, hvtb, htb⟩

/-- Theorem 5 (`P4I.Lifecycle.monotonic_phase_transition`):
    Every valid transition strictly increases phase rank, strictly increases
    phase sequence number, and cannot leave terminal `Phase.settle`. -/
theorem monotonic_phase_transition
    (tx : TransitionReceipt)
    (h : Invariant5_MonotonicLifecycle tx) :
    tx.before.phase.rank < tx.after.phase.rank ∧
    tx.before.phase ≠ Phase.settle ∧
    tx.before.phaseSeq < tx.after.phaseSeq := by
  rcases h with ⟨hstep, hseq⟩
  rcases validStep_strictly_monotonic hstep with ⟨hrank, hnonterm⟩
  exact ⟨hrank, hnonterm, hseq⟩

/-- Theorem 6 (`P4I.Settlement.buyer_full_refund_on_proven_fraud`):
    Settling on proven fraud guarantees 100% buyer escrow refund, exact buyer
    balance delta equal to `initialEscrow`, zero dishonest worker payout,
    strictly positive slashing, and `>= 2/3` committee supermajority. -/
theorem buyer_full_refund_on_proven_fraud
    (tx : TransitionReceipt)
    (h : Invariant6_BuyerFullRefundOnFraud tx)
    (hsettle : tx.after.phase = Phase.settle)
    (hfraud : tx.fraudProven = true) :
    tx.buyerRefund = tx.before.initialEscrow ∧
    tx.after.buyerBalance - tx.before.buyerBalance = tx.before.initialEscrow ∧
    tx.workerBountyPaid = 0 ∧
    0 < tx.totalSlash ∧
    (0 < tx.committeeSize → 3 * tx.fraudVotes ≥ 2 * tx.committeeSize) := by
  rcases h hsettle hfraud with ⟨_, href, hbal, hwpay, hslash, hmaj⟩
  refine ⟨href, ?_, hwpay, hslash, hmaj⟩
  omega

-- ============================================================================
-- 6. Multi-Step Inductive Supply Conservation Over Chained Traces
-- ============================================================================

/-- Chained trace validity: each transition's `before` matches the prior `after`,
    and every step preserves `Invariant1_ZeroSumConservation`. -/
inductive ConservedTrace : LedgerState → LedgerState → Prop where
  | refl (s : LedgerState) : ConservedTrace s s
  | step {s0 s1 s2 : LedgerState} (tx : TransitionReceipt) :
      tx.before = s0 →
      tx.after = s1 →
      Invariant1_ZeroSumConservation tx →
      ConservedTrace s1 s2 →
      ConservedTrace s0 s2

theorem multi_step_supply_invariant {s0 sEnd : LedgerState}
    (htrace : ConservedTrace s0 sEnd) :
    sEnd.totalSupply = s0.totalSupply := by
  induction htrace with
  | refl _ => rfl
  | step tx hb ha hinv _ ih =>
      have hstep := (exact_escrow_bond_zero_sum tx hinv).1
      rw [hb, ha] at hstep
      omega

end P4I
