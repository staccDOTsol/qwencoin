/-!
# `p4i/v2` Closed-System Zero-Sum Conservation & Bond Solvency

Machine-checked formalization in pure Lean 4 core (no Mathlib, no external imports)
of exact-integer satoshi escrow conservation and bond solvency for the `p4i/v2`
verifiable inference settlement protocol.

Scope:
  This module proves exact conservation (`totalSupply` invariant, `supplyDrift = 0`),
  100% buyer escrow refund on timeout or proven fraud, fail-closed bond solvency,
  anti-front-running unbond locks, basis-point bounty solvency, and irreversible
  burn monotonicity over arbitrary finite transaction traces `List P4ITx`.
  It models the abstract integer ledger state machine only; it does not cover
  network transport, signature implementations, hardware attestation, or market value.
-/

namespace P4IEscrow

/-- Exact integer `p4i/v2` closed-system ledger state (all balances in non-negative integer satoshis). -/
structure Ledger where
  buyerBal      : Nat
  workerBal     : Nat
  verifierBal   : Nat
  challengerBal : Nat
  escrowLocked  : Nat
  bondA         : Nat
  bondB         : Nat
  burnedTotal   : Nat
  deriving Repr, DecidableEq

/-- Bonded protocol participant subject to reveal-grief forfeiture or slashing. -/
inductive BondedParty where
  | workerA
  | verifierB
  deriving Repr, DecidableEq

/-- Total closed-system supply invariant across active balances, locked escrow, bonds, and burned satoshis. -/
def totalSupply (s : Ledger) : Nat :=
  s.buyerBal + s.workerBal + s.verifierBal + s.challengerBal +
  s.escrowLocked + s.bondA + s.bondB + s.burnedTotal

/-- Active (non-burned) circulating and locked supply inside the ledger. -/
def activeSupply (s : Ledger) : Nat :=
  s.buyerBal + s.workerBal + s.verifierBal + s.challengerBal +
  s.escrowLocked + s.bondA + s.bondB

/-- Exact signed supply drift between post-state `s'` and pre-state `s` (`0` iff exact conservation). -/
def supplyDrift (s s' : Ledger) : Int :=
  (totalSupply s' : Int) - (totalSupply s : Int)

/-- Lookup of the collateral bond held by a bonded participant. -/
def partyBond (s : Ledger) : BondedParty → Nat
  | .workerA   => s.bondA
  | .verifierB => s.bondB

theorem totalSupply_eq_active_add_burned (s : Ledger) :
    totalSupply s = activeSupply s + s.burnedTotal := by
  rfl

theorem supplyDrift_eq_zero_of_eq (s s' : Ledger) (h : totalSupply s' = totalSupply s) :
    supplyDrift s s' = 0 := by
  unfold supplyDrift
  omega

-- ============================================================================
-- Fail-Closed Exact-Integer State Transitions (`p4i/v2`)
-- ============================================================================

/-- Buyer locks `amount` satoshis into job escrow (fail-closed if `amount > s.buyerBal`). -/
def fundEscrow (s : Ledger) (amount : Nat) : Ledger :=
  if amount ≤ s.buyerBal then
    { s with
      buyerBal     := s.buyerBal - amount
      escrowLocked := s.escrowLocked + amount }
  else
    s

/-- Worker A posts `amount` satoshis into collateral bond `bondA` (fail-closed if `amount > s.workerBal`). -/
def postBondA (s : Ledger) (amount : Nat) : Ledger :=
  if amount ≤ s.workerBal then
    { s with
      workerBal := s.workerBal - amount
      bondA     := s.bondA + amount }
  else
    s

/-- Verifier / Attester B posts `amount` satoshis into collateral bond `bondB` (fail-closed if `amount > s.verifierBal`). -/
def postBondB (s : Ledger) (amount : Nat) : Ledger :=
  if amount ≤ s.verifierBal then
    { s with
      verifierBal := s.verifierBal - amount
      bondB       := s.bondB + amount }
  else
    s

/-- Worker A withdraws `amount` from `bondA` only when no job escrow is locked (prevents slash front-running). -/
def unbondA (s : Ledger) (amount : Nat) : Ledger :=
  if s.escrowLocked = 0 ∧ amount ≤ s.bondA then
    { s with
      workerBal := s.workerBal + amount
      bondA     := s.bondA - amount }
  else
    s

/-- Verifier / Attester B withdraws `amount` from `bondB` only when no job escrow is locked. -/
def unbondB (s : Ledger) (amount : Nat) : Ledger :=
  if s.escrowLocked = 0 ∧ amount ≤ s.bondB then
    { s with
      verifierBal := s.verifierBal + amount
      bondB       := s.bondB - amount }
  else
    s

/-- Cooperative settlement partitioning `s.escrowLocked` into `workerPay + verifierPay + burn`. -/
def coopSettle (s : Ledger) (workerPay verifierPay burn : Nat) : Ledger :=
  if workerPay + verifierPay + burn = s.escrowLocked then
    { s with
      workerBal    := s.workerBal + workerPay
      verifierBal  := s.verifierBal + verifierPay
      escrowLocked := 0
      burnedTotal  := s.burnedTotal + burn }
  else
    s

/-- Non-delivery timeout refunding 100% of `s.escrowLocked` back to the buyer. -/
def timeoutRefund (s : Ledger) : Ledger :=
  { s with
    buyerBal     := s.buyerBal + s.escrowLocked
    escrowLocked := 0 }

/-- Proven single-cheater slash on Worker A:
    refunds 100% of `escrowLocked` to buyer, pays `challengerBounty` to challenger,
    and provably burns `slashA - challengerBounty` (fail-closed unless `slashA ≤ bondA` and `challengerBounty ≤ slashA`). -/
def singleSlash (s : Ledger) (slashA challengerBounty : Nat) : Ledger :=
  if slashA ≤ s.bondA ∧ challengerBounty ≤ slashA then
    { s with
      buyerBal      := s.buyerBal + s.escrowLocked
      challengerBal := s.challengerBal + challengerBounty
      escrowLocked  := 0
      bondA         := s.bondA - slashA
      burnedTotal   := s.burnedTotal + (slashA - challengerBounty) }
  else
    s

/-- Proven collusion double-slash on Worker A + Attester B:
    refunds 100% of `escrowLocked` to buyer, slashes `bondA` and `bondB`,
    pays `challengerBounty` to challenger, and burns `(slashA + slashB) - challengerBounty`. -/
def cartelDoubleSlash (s : Ledger) (slashA slashB challengerBounty : Nat) : Ledger :=
  if slashA ≤ s.bondA ∧ slashB ≤ s.bondB ∧ challengerBounty ≤ slashA + slashB then
    { s with
      buyerBal      := s.buyerBal + s.escrowLocked
      challengerBal := s.challengerBal + challengerBounty
      escrowLocked  := 0
      bondA         := s.bondA - slashA
      bondB         := s.bondB - slashB
      burnedTotal   := s.burnedTotal + (slashA + slashB - challengerBounty) }
  else
    s

/-- Sealed commit-without-reveal griefing forfeiture on either Worker A or Verifier B:
    deducts `forfeit` from the offender's bond, credits `challengerShare ≤ forfeit` to challenger,
    and burns `forfeit - challengerShare` (leaving `escrowLocked` intact for reassignment or timeout refund). -/
def revealGriefForfeit (s : Ledger) (party : BondedParty) (forfeit challengerShare : Nat) : Ledger :=
  if forfeit ≤ partyBond s party ∧ challengerShare ≤ forfeit then
    match party with
    | .workerA =>
      { s with
        challengerBal := s.challengerBal + challengerShare
        bondA         := s.bondA - forfeit
        burnedTotal   := s.burnedTotal + (forfeit - challengerShare) }
    | .verifierB =>
      { s with
        challengerBal := s.challengerBal + challengerShare
        bondB         := s.bondB - forfeit
        burnedTotal   := s.burnedTotal + (forfeit - challengerShare) }
  else
    s

/-- Complete transaction alphabet for closed-system `p4i/v2` escrow and bond traces. -/
inductive P4ITx where
  | fundEscrow         (amount : Nat)
  | postBondA          (amount : Nat)
  | postBondB          (amount : Nat)
  | unbondA            (amount : Nat)
  | unbondB            (amount : Nat)
  | coopSettle         (workerPay verifierPay burn : Nat)
  | timeoutRefund
  | singleSlash        (slashA challengerBounty : Nat)
  | cartelDoubleSlash  (slashA slashB challengerBounty : Nat)
  | revealGriefForfeit (party : BondedParty) (forfeit challengerShare : Nat)
  deriving Repr, DecidableEq

/-- Single-step ledger transition function. -/
def applyTx (s : Ledger) : P4ITx → Ledger
  | .fundEscrow amount                                => fundEscrow s amount
  | .postBondA amount                                 => postBondA s amount
  | .postBondB amount                                 => postBondB s amount
  | .unbondA amount                                   => unbondA s amount
  | .unbondB amount                                   => unbondB s amount
  | .coopSettle workerPay verifierPay burn            => coopSettle s workerPay verifierPay burn
  | .timeoutRefund                                    => timeoutRefund s
  | .singleSlash slashA challengerBounty              => singleSlash s slashA challengerBounty
  | .cartelDoubleSlash slashA slashB challengerBounty => cartelDoubleSlash s slashA slashB challengerBounty
  | .revealGriefForfeit party forfeit challengerShare => revealGriefForfeit s party forfeit challengerShare

/-- Multi-step execution of an arbitrary finite transaction trace. -/
def applyTrace (s : Ledger) : List P4ITx → Ledger
  | []         => s
  | tx :: rest => applyTrace (applyTx s tx) rest

-- ============================================================================
-- Headline Theorem 1: Buyer Escrow Funding Conservation
-- ============================================================================

/-- 1. Buyer funding `amount ≤ s.buyerBal` preserves `totalSupply`, yields `supplyDrift = 0`,
    and transfers exactly `amount` from `buyerBal` into `escrowLocked`. -/
theorem fund_escrow_conserves (s : Ledger) (amount : Nat) (h : amount ≤ s.buyerBal) :
    let s' := fundEscrow s amount
    totalSupply s' = totalSupply s ∧
    supplyDrift s s' = 0 ∧
    s'.buyerBal = s.buyerBal - amount ∧
    s'.escrowLocked = s.escrowLocked + amount := by
  dsimp only
  unfold fundEscrow
  rw [ite_eq_left h]
  dsimp only [totalSupply, supplyDrift]
  exact ⟨by omega, by omega, rfl, rfl⟩

-- ============================================================================
-- Headline Theorem 2: Cooperative Settlement Conservation
-- ============================================================================

/-- 2. Cooperative settlement (`workerPay + verifierPay + burn = s.escrowLocked`)
    preserves `totalSupply`, yields `supplyDrift = 0`, and clears `escrowLocked` to `0`. -/
theorem coop_settle_conserves (s : Ledger) (workerPay verifierPay burn : Nat)
    (h : workerPay + verifierPay + burn = s.escrowLocked) :
    let s' := coopSettle s workerPay verifierPay burn
    totalSupply s' = totalSupply s ∧
    supplyDrift s s' = 0 ∧
    s'.escrowLocked = 0 ∧
    s'.workerBal = s.workerBal + workerPay ∧
    s'.verifierBal = s.verifierBal + verifierPay ∧
    s'.burnedTotal = s.burnedTotal + burn := by
  dsimp only
  unfold coopSettle
  rw [ite_eq_left h]
  dsimp only [totalSupply, supplyDrift]
  exact ⟨by omega, by omega, rfl, rfl, rfl, rfl⟩

-- ============================================================================
-- Headline Theorem 3: Non-Delivery Timeout Refund Conservation
-- ============================================================================

/-- 3. Non-delivery timeout refunds 100% of `s.escrowLocked` to the buyer,
    clears `escrowLocked`, and preserves `totalSupply` (`supplyDrift = 0`). -/
theorem timeout_refund_conserves (s : Ledger) :
    let s' := timeoutRefund s
    totalSupply s' = totalSupply s ∧
    supplyDrift s s' = 0 ∧
    s'.buyerBal = s.buyerBal + s.escrowLocked ∧
    s'.escrowLocked = 0 := by
  dsimp only [timeoutRefund, totalSupply, supplyDrift]
  exact ⟨by omega, by omega, rfl, rfl⟩

-- ============================================================================
-- Headline Theorem 4: Proven Cheater Single-Slash Conservation & 100% Refund
-- ============================================================================

/-- 4. Proven cheater slash (`bondA ≥ slashA`, `challengerBounty ≤ slashA`) refunds 100%
    of `s.escrowLocked` to buyer, pays `challengerBounty` to challenger, burns
    `slashA - challengerBounty`, debits `slashA` from `bondA`, and preserves `totalSupply`
    with exact `supplyDrift = 0`. -/
theorem single_slash_conserves_and_refunds (s : Ledger) (slashA challengerBounty : Nat)
    (hBond : s.bondA ≥ slashA) (hBounty : challengerBounty ≤ slashA) :
    let s' := singleSlash s slashA challengerBounty
    totalSupply s' = totalSupply s ∧
    supplyDrift s s' = 0 ∧
    s'.buyerBal = s.buyerBal + s.escrowLocked ∧
    s'.escrowLocked = 0 ∧
    s'.challengerBal = s.challengerBal + challengerBounty ∧
    s'.bondA = s.bondA - slashA ∧
    s'.burnedTotal = s.burnedTotal + (slashA - challengerBounty) := by
  have hGuard : slashA ≤ s.bondA ∧ challengerBounty ≤ slashA := ⟨hBond, hBounty⟩
  dsimp only
  unfold singleSlash
  rw [ite_eq_left hGuard]
  dsimp only [totalSupply, supplyDrift]
  exact ⟨by omega, by omega, rfl, rfl, rfl, rfl, rfl⟩

-- ============================================================================
-- Headline Theorem 5: Colluding Worker A + Attester B Double-Slash Conservation
-- ============================================================================

/-- 5. Cartel double-slash on colluding Worker A and Attester B (`bondA ≥ slashA`,
    `bondB ≥ slashB`, `challengerBounty ≤ slashA + slashB`) refunds buyer 100% of
    `s.escrowLocked`, pays `challengerBounty`, burns `slashA + slashB - challengerBounty`,
    and preserves `totalSupply` (`supplyDrift = 0`). -/
theorem cartel_double_slash_conserves (s : Ledger) (slashA slashB challengerBounty : Nat)
    (hBondA : s.bondA ≥ slashA) (hBondB : s.bondB ≥ slashB)
    (hBounty : challengerBounty ≤ slashA + slashB) :
    let s' := cartelDoubleSlash s slashA slashB challengerBounty
    totalSupply s' = totalSupply s ∧
    supplyDrift s s' = 0 ∧
    s'.buyerBal = s.buyerBal + s.escrowLocked ∧
    s'.escrowLocked = 0 ∧
    s'.challengerBal = s.challengerBal + challengerBounty ∧
    s'.bondA = s.bondA - slashA ∧
    s'.bondB = s.bondB - slashB ∧
    s'.burnedTotal = s.burnedTotal + (slashA + slashB - challengerBounty) := by
  have hGuard : slashA ≤ s.bondA ∧ slashB ≤ s.bondB ∧ challengerBounty ≤ slashA + slashB :=
    ⟨hBondA, hBondB, hBounty⟩
  dsimp only
  unfold cartelDoubleSlash
  rw [ite_eq_left hGuard]
  dsimp only [totalSupply, supplyDrift]
  exact ⟨by omega, by omega, rfl, rfl, rfl, rfl, rfl, rfl⟩

-- ============================================================================
-- Headline Theorem 6: Sealed Commit-Without-Reveal Forfeiture Conservation
-- ============================================================================

/-- 6. Commit-without-reveal griefing forfeiture on either Worker A or Verifier B
    deducts `forfeit` from the offending party's bond, credits `challengerShare ≤ forfeit`
    to challenger, burns `forfeit - challengerShare`, preserves `escrowLocked`,
    and preserves `totalSupply` (`supplyDrift = 0`). -/
theorem reveal_grief_forfeit_conserves (s : Ledger) (party : BondedParty)
    (forfeit challengerShare : Nat)
    (hBond : forfeit ≤ partyBond s party) (hShare : challengerShare ≤ forfeit) :
    let s' := revealGriefForfeit s party forfeit challengerShare
    totalSupply s' = totalSupply s ∧
    supplyDrift s s' = 0 ∧
    partyBond s' party = partyBond s party - forfeit ∧
    s'.challengerBal = s.challengerBal + challengerShare ∧
    s'.burnedTotal = s.burnedTotal + (forfeit - challengerShare) ∧
    s'.escrowLocked = s.escrowLocked := by
  have hGuard : forfeit ≤ partyBond s party ∧ challengerShare ≤ forfeit := ⟨hBond, hShare⟩
  dsimp only
  unfold revealGriefForfeit
  rw [ite_eq_left hGuard]
  cases party with
  | workerA =>
    dsimp only [partyBond] at hBond ⊢
    dsimp only [totalSupply, supplyDrift]
    exact ⟨by omega, by omega, rfl, rfl, rfl, rfl⟩
  | verifierB =>
    dsimp only [partyBond] at hBond ⊢
    dsimp only [totalSupply, supplyDrift]
    exact ⟨by omega, by omega, rfl, rfl, rfl, rfl⟩

-- ============================================================================
-- Universal Step Conservation & Headline Theorem 7: Inductive Trace Conservation
-- ============================================================================

/-- Every individual fail-closed transition in `P4ITx` unconditionally conserves `totalSupply`. -/
theorem applyTx_conserves (s : Ledger) (tx : P4ITx) :
    totalSupply (applyTx s tx) = totalSupply s := by
  cases tx with
  | fundEscrow amount =>
    simp only [applyTx, fundEscrow]
    split <;> simp only [totalSupply] <;> omega
  | postBondA amount =>
    simp only [applyTx, postBondA]
    split <;> simp only [totalSupply] <;> omega
  | postBondB amount =>
    simp only [applyTx, postBondB]
    split <;> simp only [totalSupply] <;> omega
  | unbondA amount =>
    simp only [applyTx, unbondA]
    split <;> simp only [totalSupply] <;> omega
  | unbondB amount =>
    simp only [applyTx, unbondB]
    split <;> simp only [totalSupply] <;> omega
  | coopSettle workerPay verifierPay burn =>
    simp only [applyTx, coopSettle]
    split <;> simp only [totalSupply] <;> omega
  | timeoutRefund =>
    simp only [applyTx, timeoutRefund, totalSupply]
    omega
  | singleSlash slashA challengerBounty =>
    simp only [applyTx, singleSlash]
    split <;> simp only [totalSupply] <;> omega
  | cartelDoubleSlash slashA slashB challengerBounty =>
    simp only [applyTx, cartelDoubleSlash]
    split <;> simp only [totalSupply] <;> omega
  | revealGriefForfeit party forfeit challengerShare =>
    simp only [applyTx, revealGriefForfeit]
    split
    · rename_i hGuard
      cases party with
      | workerA =>
        simp only [partyBond] at hGuard
        simp only [totalSupply]
        omega
      | verifierB =>
        simp only [partyBond] at hGuard
        simp only [totalSupply]
        omega
    · rfl

/-- 7. Inductive Closed-System Conservation Theorem:
    for ANY initial ledger state `s` and ANY arbitrary finite sequence `txs : List P4ITx`,
    `totalSupply (applyTrace s txs) = totalSupply s`. -/
theorem trace_inductive_conservation (s : Ledger) (txs : List P4ITx) :
    totalSupply (applyTrace s txs) = totalSupply s := by
  induction txs generalizing s with
  | nil => rfl
  | cons tx rest ih =>
    simp only [applyTrace]
    rw [ih (applyTx s tx)]
    exact applyTx_conserves s tx

/-- Universal zero supply drift corollary over arbitrary finite traces (`supply_drift = 0`). -/
theorem trace_zero_supply_drift (s : Ledger) (txs : List P4ITx) :
    supplyDrift s (applyTrace s txs) = 0 := by
  exact supplyDrift_eq_zero_of_eq s (applyTrace s txs) (trace_inductive_conservation s txs)

-- ============================================================================
-- Bond Solvency, Fail-Closed Rejection, Anti-Front-Running & Burn Monotonicity
-- ============================================================================

/-- Bond solvency for single-cheater slash:
    (a) under sufficient bond and bounded bounty, debited bond exactly equals bounty + burn;
    (b) under insolvent parameters (`bondA < slashA` or `slashA < challengerBounty`),
        `singleSlash` fails closed and leaves the ledger unchanged. -/
theorem single_slash_bond_solvency (s : Ledger) (slashA challengerBounty : Nat) :
    (slashA ≤ s.bondA ∧ challengerBounty ≤ slashA →
      (singleSlash s slashA challengerBounty).bondA + slashA = s.bondA ∧
      challengerBounty + (slashA - challengerBounty) = slashA ∧
      challengerBounty + (slashA - challengerBounty) ≤ s.bondA) ∧
    (s.bondA < slashA ∨ slashA < challengerBounty →
      singleSlash s slashA challengerBounty = s) := by
  constructor
  · intro h
    unfold singleSlash
    rw [ite_eq_left h]
    dsimp only
    exact ⟨by omega, by omega, by omega⟩
  · intro hBad
    have hNot : ¬ (slashA ≤ s.bondA ∧ challengerBounty ≤ slashA) := by omega
    unfold singleSlash
    rw [ite_eq_right hNot]

/-- Bond solvency for cartel double-slash:
    (a) under sufficient bonds and bounded bounty, combined debited bonds exactly cover bounty + burn;
    (b) under insolvent parameters, `cartelDoubleSlash` fails closed and leaves the ledger unchanged. -/
theorem cartel_double_slash_bond_solvency (s : Ledger) (slashA slashB challengerBounty : Nat) :
    (slashA ≤ s.bondA ∧ slashB ≤ s.bondB ∧ challengerBounty ≤ slashA + slashB →
      (cartelDoubleSlash s slashA slashB challengerBounty).bondA + slashA = s.bondA ∧
      (cartelDoubleSlash s slashA slashB challengerBounty).bondB + slashB = s.bondB ∧
      challengerBounty + (slashA + slashB - challengerBounty) = slashA + slashB ∧
      challengerBounty + (slashA + slashB - challengerBounty) ≤ s.bondA + s.bondB) ∧
    (s.bondA < slashA ∨ s.bondB < slashB ∨ slashA + slashB < challengerBounty →
      cartelDoubleSlash s slashA slashB challengerBounty = s) := by
  constructor
  · intro h
    unfold cartelDoubleSlash
    rw [ite_eq_left h]
    dsimp only
    exact ⟨by omega, by omega, by omega, by omega⟩
  · intro hBad
    have hNot : ¬ (slashA ≤ s.bondA ∧ slashB ≤ s.bondB ∧ challengerBounty ≤ slashA + slashB) := by
      omega
    unfold cartelDoubleSlash
    rw [ite_eq_right hNot]

/-- Exact integer basis-point bounty solvency (`0 ≤ bountyBps ≤ 10000`, e.g. `5000` = 50% in `p4i/v2`):
    integer floor division `(slashTotal * bountyBps) / 10000` never exceeds `slashTotal`. -/
theorem bps_bounty_solvent (slashTotal bountyBps : Nat) (hBps : bountyBps ≤ 10000) :
    (slashTotal * bountyBps) / 10000 ≤ slashTotal := by
  have hMul : slashTotal * bountyBps ≤ slashTotal * 10000 := Nat.mul_le_mul_left slashTotal hBps
  calc
    (slashTotal * bountyBps) / 10000 ≤ (slashTotal * 10000) / 10000 :=
      Nat.div_le_div_right hMul
    _ = slashTotal := Nat.mul_div_cancel slashTotal (by decide)

/-- Anti-front-running bond lock: while `s.escrowLocked > 0`, neither Worker A nor Verifier B
    can withdraw collateral via `unbondA` or `unbondB`. -/
theorem unbond_blocked_while_escrow_locked (s : Ledger) (amount : Nat) (hLock : s.escrowLocked > 0) :
    unbondA s amount = s ∧ unbondB s amount = s := by
  have hNe : s.escrowLocked ≠ 0 := by omega
  simp only [unbondA, unbondB, hNe, false_and, ↓reduceIte, and_self]

/-- Single-step burn monotonicity: no transition in `P4ITx` can ever reduce `burnedTotal`. -/
theorem applyTx_burned_monotone (s : Ledger) (tx : P4ITx) :
    s.burnedTotal ≤ (applyTx s tx).burnedTotal := by
  cases tx with
  | fundEscrow amount =>
    simp only [applyTx, fundEscrow]
    split
    · dsimp only; omega
    · exact Nat.le_refl _
  | postBondA amount =>
    simp only [applyTx, postBondA]
    split
    · dsimp only; omega
    · exact Nat.le_refl _
  | postBondB amount =>
    simp only [applyTx, postBondB]
    split
    · dsimp only; omega
    · exact Nat.le_refl _
  | unbondA amount =>
    simp only [applyTx, unbondA]
    split
    · dsimp only; omega
    · exact Nat.le_refl _
  | unbondB amount =>
    simp only [applyTx, unbondB]
    split
    · dsimp only; omega
    · exact Nat.le_refl _
  | coopSettle workerPay verifierPay burn =>
    simp only [applyTx, coopSettle]
    split
    · dsimp only; omega
    · exact Nat.le_refl _
  | timeoutRefund =>
    simp only [applyTx, timeoutRefund]
    exact Nat.le_refl _
  | singleSlash slashA challengerBounty =>
    simp only [applyTx, singleSlash]
    split
    · dsimp only; omega
    · exact Nat.le_refl _
  | cartelDoubleSlash slashA slashB challengerBounty =>
    simp only [applyTx, cartelDoubleSlash]
    split
    · dsimp only; omega
    · exact Nat.le_refl _
  | revealGriefForfeit party forfeit challengerShare =>
    simp only [applyTx, revealGriefForfeit]
    split
    · cases party <;> dsimp only <;> omega
    · exact Nat.le_refl _

/-- Irreversible burn monotonicity over arbitrary finite traces. -/
theorem trace_burned_monotone (s : Ledger) (txs : List P4ITx) :
    s.burnedTotal ≤ (applyTrace s txs).burnedTotal := by
  induction txs generalizing s with
  | nil => exact Nat.le_refl _
  | cons tx rest ih =>
    simp only [applyTrace]
    exact Nat.le_trans (applyTx_burned_monotone s tx) (ih (applyTx s tx))

/-- Non-inflation bound: active circulating/locked supply after any finite trace never exceeds initial `totalSupply`. -/
theorem trace_active_supply_bounded (s : Ledger) (txs : List P4ITx) :
    activeSupply (applyTrace s txs) + (applyTrace s txs).burnedTotal = totalSupply s ∧
    activeSupply (applyTrace s txs) ≤ totalSupply s := by
  have hCons := trace_inductive_conservation s txs
  rw [totalSupply_eq_active_add_burned] at hCons
  exact ⟨hCons, by omega⟩

-- ============================================================================
-- Non-Vacuity Concrete Multi-Step Trace Check (Kernel `decide`)
-- ============================================================================

private def sampleGenesis : Ledger :=
  { buyerBal      := 100000
    workerBal     := 50000
    verifierBal   := 50000
    challengerBal := 0
    escrowLocked  := 0
    bondA         := 0
    bondB         := 0
    burnedTotal   := 0 }

private def sampleLifecycleTrace : List P4ITx :=
  [ .postBondA 40000
  , .postBondB 40000
  , .fundEscrow 10000
  , .revealGriefForfeit .verifierB 5000 2500
  , .coopSettle 7000 2500 500
  , .fundEscrow 12000
  , .cartelDoubleSlash 30000 30000 30000
  ]

theorem sample_lifecycle_conserves :
    let finalState := applyTrace sampleGenesis sampleLifecycleTrace
    totalSupply finalState = totalSupply sampleGenesis ∧
    supplyDrift sampleGenesis finalState = 0 ∧
    finalState.buyerBal = 90000 ∧
    finalState.workerBal = 17000 ∧
    finalState.verifierBal = 12500 ∧
    finalState.challengerBal = 32500 ∧
    finalState.escrowLocked = 0 ∧
    finalState.bondA = 10000 ∧
    finalState.bondB = 5000 ∧
    finalState.burnedTotal = 33000 := by
  decide

-- ============================================================================
-- Machine-Checked Kernel Axiom Verification (`#print axioms`)
-- ============================================================================

#print axioms fund_escrow_conserves
#print axioms coop_settle_conserves
#print axioms timeout_refund_conserves
#print axioms single_slash_conserves_and_refunds
#print axioms cartel_double_slash_conserves
#print axioms reveal_grief_forfeit_conserves
#print axioms trace_inductive_conservation
#print axioms trace_zero_supply_drift
#print axioms single_slash_bond_solvency
#print axioms cartel_double_slash_bond_solvency
#print axioms bps_bounty_solvent
#print axioms unbond_blocked_while_escrow_locked
#print axioms trace_burned_monotone
#print axioms trace_active_supply_bounded
#print axioms sample_lifecycle_conserves

end P4IEscrow
