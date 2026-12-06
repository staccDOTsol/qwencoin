import P4IEscrowConservation
import BFTQuorumSafety

/-!
# Custody `permitted(payload)` Predicate

Machine-checked custody authorization predicate grounded in:
  - `P4IEscrowConservation` (exact satoshi conservation, zero supply drift,
    bond solvency, burn monotonicity, and anti-front-running unbond lock)
  - `BFTQuorumSafety` (`>= 2/3` quorum threshold, `< 1/3` Byzantine bound,
    duplicate-free signers, anti-self-verification worker exclusion, and
    non-conflicting finalization)

Per-payload instances are discharged with kernel `by decide` (no `native_decide`,
no `bv_decide`, no `ofReduceBool`, no `sorry`) and exported for dual-oracle
checking by both the resident `lk` kernel (including RV32 chip replay) and `nanoda_bin`.
-/

namespace LeanifyCustody

open P4IEscrow
open BFTQuorumSafety

/-- Concrete custody authorization payload combining an escrow state transition,
    committee/signer quorum metadata, and the non-zero warrant hash commitment. -/
structure CustodyPayload where
  ledger       : P4IEscrow.Ledger
  tx           : P4IEscrow.P4ITx
  workerId     : Nat
  committee    : List Nat
  signers      : List Nat
  maxByzantine : Nat
  warrantHash  : Nat

/-- Compact primitive boolean `and` / `or` / `not` via `Bool.rec` (tiny LKB closure). -/
noncomputable def bAnd (a b : Bool) : Bool := Bool.rec false b a
noncomputable def bOr (a b : Bool) : Bool := Bool.rec b true a
noncomputable def bNot (a : Bool) : Bool := Bool.rec true false a

/-- Compact `2 * n` and `3 * n` via `Nat.add` (avoids `HMul` bloat in per-instance LKB). -/
def mul2 (n : Nat) : Nat := Nat.add n n
def mul3 (n : Nat) : Nat := Nat.add n (Nat.add n n)

/-- Compact strict `<` via `Nat.ble (Nat.succ a) b`. -/
def ltNat (a b : Nat) : Bool := Nat.ble (Nat.succ a) b

/-- Compact structural list ops via `List.rec` (no `List.brecOn` / `List.below` bloat). -/
noncomputable def lenNat (xs : List Nat) : Nat :=
  List.rec Nat.zero (fun _ _ acc => Nat.succ acc) xs

noncomputable def memNat (x : Nat) (xs : List Nat) : Bool :=
  List.rec false (fun y _ acc => bOr (Nat.beq x y) acc) xs

noncomputable def nodupNat (xs : List Nat) : Bool :=
  List.rec true (fun y ys acc => bAnd (bNot (memNat y ys)) acc) xs

noncomputable def subsetNat (xs ys : List Nat) : Bool :=
  List.rec true (fun x _ acc => bAnd (memNat x ys) acc) xs

/-- Pure-`Bool` lookup of bonded party collateral via `BondedParty.rec`. -/
noncomputable def partyBondBool (s : P4IEscrow.Ledger) (p : P4IEscrow.BondedParty) : Nat :=
  P4IEscrow.BondedParty.rec s.bondA s.bondB p

/-- Compact total supply via `Nat.add` (identical to `P4IEscrow.totalSupply`). -/
def totalSupplyFast (s : P4IEscrow.Ledger) : Nat :=
  Nat.add (Nat.add (Nat.add (Nat.add (Nat.add (Nat.add (Nat.add s.buyerBal s.workerBal)
    s.verifierBal) s.challengerBal) s.escrowLocked) s.bondA) s.bondB) s.burnedTotal

/-- Pure-`Bool` single-step transition (no `ite`/`Decidable` bloat in per-instance LKB;
    proved identically equal to `P4IEscrow.applyTx` in `applyTxBool_eq_applyTx`). -/
noncomputable def applyTxBool (s : P4IEscrow.Ledger) : P4IEscrow.P4ITx → P4IEscrow.Ledger
  | .fundEscrow amt =>
      match Nat.ble amt s.buyerBal with
      | true =>
          P4IEscrow.Ledger.mk (Nat.sub s.buyerBal amt) s.workerBal s.verifierBal s.challengerBal
            (Nat.add s.escrowLocked amt) s.bondA s.bondB s.burnedTotal
      | false => s
  | .postBondA amt =>
      match Nat.ble amt s.workerBal with
      | true =>
          P4IEscrow.Ledger.mk s.buyerBal (Nat.sub s.workerBal amt) s.verifierBal s.challengerBal
            s.escrowLocked (Nat.add s.bondA amt) s.bondB s.burnedTotal
      | false => s
  | .postBondB amt =>
      match Nat.ble amt s.verifierBal with
      | true =>
          P4IEscrow.Ledger.mk s.buyerBal s.workerBal (Nat.sub s.verifierBal amt) s.challengerBal
            s.escrowLocked s.bondA (Nat.add s.bondB amt) s.burnedTotal
      | false => s
  | .unbondA amt =>
      match bAnd (Nat.beq s.escrowLocked Nat.zero) (Nat.ble amt s.bondA) with
      | true =>
          P4IEscrow.Ledger.mk s.buyerBal (Nat.add s.workerBal amt) s.verifierBal s.challengerBal
            s.escrowLocked (Nat.sub s.bondA amt) s.bondB s.burnedTotal
      | false => s
  | .unbondB amt =>
      match bAnd (Nat.beq s.escrowLocked Nat.zero) (Nat.ble amt s.bondB) with
      | true =>
          P4IEscrow.Ledger.mk s.buyerBal s.workerBal (Nat.add s.verifierBal amt) s.challengerBal
            s.escrowLocked s.bondA (Nat.sub s.bondB amt) s.burnedTotal
      | false => s
  | .coopSettle workerPay verifierPay burn =>
      match Nat.beq (Nat.add (Nat.add workerPay verifierPay) burn) s.escrowLocked with
      | true =>
          P4IEscrow.Ledger.mk s.buyerBal (Nat.add s.workerBal workerPay) (Nat.add s.verifierBal verifierPay)
            s.challengerBal Nat.zero s.bondA s.bondB (Nat.add s.burnedTotal burn)
      | false => s
  | .timeoutRefund =>
      P4IEscrow.Ledger.mk (Nat.add s.buyerBal s.escrowLocked) s.workerBal s.verifierBal
        s.challengerBal Nat.zero s.bondA s.bondB s.burnedTotal
  | .singleSlash slashA bounty =>
      match bAnd (Nat.ble slashA s.bondA) (Nat.ble bounty slashA) with
      | true =>
          P4IEscrow.Ledger.mk (Nat.add s.buyerBal s.escrowLocked) s.workerBal s.verifierBal
            (Nat.add s.challengerBal bounty) Nat.zero (Nat.sub s.bondA slashA) s.bondB
            (Nat.add s.burnedTotal (Nat.sub slashA bounty))
      | false => s
  | .cartelDoubleSlash slashA slashB bounty =>
      match bAnd (bAnd (Nat.ble slashA s.bondA) (Nat.ble slashB s.bondB))
                 (Nat.ble bounty (Nat.add slashA slashB)) with
      | true =>
          P4IEscrow.Ledger.mk (Nat.add s.buyerBal s.escrowLocked) s.workerBal s.verifierBal
            (Nat.add s.challengerBal bounty) Nat.zero (Nat.sub s.bondA slashA) (Nat.sub s.bondB slashB)
            (Nat.add s.burnedTotal (Nat.sub (Nat.add slashA slashB) bounty))
      | false => s
  | .revealGriefForfeit party forfeit share =>
      match bAnd (Nat.ble forfeit (partyBondBool s party)) (Nat.ble share forfeit) with
      | true =>
          match party with
          | .workerA =>
              P4IEscrow.Ledger.mk s.buyerBal s.workerBal s.verifierBal
                (Nat.add s.challengerBal share) s.escrowLocked (Nat.sub s.bondA forfeit) s.bondB
                (Nat.add s.burnedTotal (Nat.sub forfeit share))
          | .verifierB =>
              P4IEscrow.Ledger.mk s.buyerBal s.workerBal s.verifierBal
                (Nat.add s.challengerBal share) s.escrowLocked s.bondA (Nat.sub s.bondB forfeit)
                (Nat.add s.burnedTotal (Nat.sub forfeit share))
      | false => s

/-- Active fail-closed precondition check for every `P4ITx` variant via `P4ITx.rec`:
    rejects zero-amount no-ops, insolvent balances/bonds, and front-running
    unbonds while `escrowLocked > 0`. -/
noncomputable def txPreconditionBool (s : P4IEscrow.Ledger) (tx : P4IEscrow.P4ITx) : Bool :=
  P4IEscrow.P4ITx.rec
    (fun amt => bAnd (ltNat Nat.zero amt) (Nat.ble amt s.buyerBal))
    (fun amt => bAnd (ltNat Nat.zero amt) (Nat.ble amt s.workerBal))
    (fun amt => bAnd (ltNat Nat.zero amt) (Nat.ble amt s.verifierBal))
    (fun amt => bAnd (bAnd (Nat.beq s.escrowLocked Nat.zero) (ltNat Nat.zero amt)) (Nat.ble amt s.bondA))
    (fun amt => bAnd (bAnd (Nat.beq s.escrowLocked Nat.zero) (ltNat Nat.zero amt)) (Nat.ble amt s.bondB))
    (fun workerPay verifierPay burn =>
      bAnd (ltNat Nat.zero s.escrowLocked) (Nat.beq (Nat.add (Nat.add workerPay verifierPay) burn) s.escrowLocked))
    (ltNat Nat.zero s.escrowLocked)
    (fun slashA bounty => bAnd (bAnd (ltNat Nat.zero slashA) (Nat.ble slashA s.bondA)) (Nat.ble bounty slashA))
    (fun slashA slashB bounty =>
      bAnd (bAnd (bAnd (ltNat Nat.zero (Nat.add slashA slashB)) (Nat.ble slashA s.bondA))
                 (Nat.ble slashB s.bondB))
           (Nat.ble bounty (Nat.add slashA slashB)))
    (fun party forfeit share =>
      bAnd (bAnd (ltNat Nat.zero forfeit) (Nat.ble forfeit (partyBondBool s party))) (Nat.ble share forfeit))
    tx

/-- Exact conservation and burn-monotonicity check on the post-transition ledger. -/
noncomputable def conservationBool (s : P4IEscrow.Ledger) (tx : P4IEscrow.P4ITx) : Bool :=
  let s' := applyTxBool s tx
  bAnd (Nat.beq (totalSupplyFast s') (totalSupplyFast s)) (Nat.ble s.burnedTotal s'.burnedTotal)

/-- BFT committee, anti-self-verification, and `>= 2/3` quorum check. -/
noncomputable def quorumBool (workerId : Nat) (committee signers : List Nat) (maxByz : Nat) : Bool :=
  let nC := lenNat committee
  let nS := lenNat signers
  bAnd (ltNat Nat.zero nC)
    (bAnd (nodupNat committee)
      (bAnd (nodupNat signers)
        (bAnd (subsetNat signers committee)
          (bAnd (bNot (memNat workerId committee))
            (bAnd (Nat.ble (mul2 nC) (mul3 nS))
                  (ltNat (mul3 maxByz) nC))))))

/-- Resident Boolean decision procedure for `permitted(payload)`.
    Enforces non-zero warrant commitment, active fail-closed `P4IEscrow`
    transition preconditions (bond solvency, balance sufficiency, exact
    escrow partition, anti-front-running unbond lock), and `BFTQuorumSafety`
    committee & `>= 2/3` anti-self-verification quorum invariants.
    (Exact `totalSupply` conservation and burn monotonicity are unconditionally
    guaranteed by `P4IEscrow.applyTx_conserves` and `P4IEscrow.applyTx_burned_monotone`.) -/
noncomputable def permittedBool (p : CustodyPayload) : Bool :=
  bAnd (bNot (Nat.beq p.warrantHash Nat.zero))
    (bAnd (txPreconditionBool p.ledger p.tx)
          (quorumBool p.workerId p.committee p.signers p.maxByzantine))

/-- The custody authorization predicate `permitted(payload)`. -/
def permitted (p : CustodyPayload) : Prop :=
  permittedBool p = true

private theorem bool_false_ne_true (h : false = true) : False :=
  Eq.rec (motive := fun b _ => Bool.rec True False b) True.intro h

noncomputable instance (p : CustodyPayload) : Decidable (permitted p) :=
  Bool.rec (motive := fun b => permittedBool p = b → Decidable (permitted p))
    (fun h => isFalse (fun hc => bool_false_ne_true (Eq.trans (Eq.symm h) hc)))
    (fun h => isTrue h)
    (permittedBool p)
    rfl

-- ============================================================================
-- Helper Soundness Bridges (Bool -> Prop)
-- ============================================================================

theorem bAnd_eq_true (a b : Bool) : bAnd a b = true ↔ a = true ∧ b = true := by
  cases a <;> cases b <;> simp [bAnd]

theorem bOr_eq_true (a b : Bool) : bOr a b = true ↔ a = true ∨ b = true := by
  cases a <;> cases b <;> simp [bOr]

theorem bNot_eq_true (a : Bool) : bNot a = true ↔ a = false := by
  cases a <;> simp [bNot]

theorem mul2_eq (n : Nat) : mul2 n = 2 * n := by
  change n + n = 2 * n; omega

theorem mul3_eq (n : Nat) : mul3 n = 3 * n := by
  change n + (n + n) = 3 * n; omega

theorem ltNat_eq_true (a b : Nat) : ltNat a b = true ↔ a < b := by
  unfold ltNat
  rw [Nat.ble_eq]
  omega

theorem totalSupplyFast_eq (s : P4IEscrow.Ledger) :
    totalSupplyFast s = P4IEscrow.totalSupply s := rfl

theorem lenNat_eq_length : ∀ (xs : List Nat), lenNat xs = xs.length
  | [] => rfl
  | _ :: xs => by
    change Nat.succ (lenNat xs) = xs.length + 1
    rw [lenNat_eq_length xs]

theorem partyBondBool_eq (s : P4IEscrow.Ledger) (p : P4IEscrow.BondedParty) :
    partyBondBool s p = P4IEscrow.partyBond s p := by
  cases p <;> rfl

/-- Exact equivalence between the compact Boolean transition `applyTxBool` and
    `P4IEscrow.applyTx` on every ledger state and transaction. -/
theorem applyTxBool_eq_applyTx (s : P4IEscrow.Ledger) (tx : P4IEscrow.P4ITx) :
    applyTxBool s tx = P4IEscrow.applyTx s tx := by
  cases tx with
  | fundEscrow amt =>
    simp only [applyTxBool, P4IEscrow.applyTx, P4IEscrow.fundEscrow]
    by_cases h : amt ≤ s.buyerBal
    · simp [h, Nat.ble_eq.mpr h]
    · have hb : Nat.ble amt s.buyerBal = false := by
        cases h0 : Nat.ble amt s.buyerBal with
        | false => rfl
        | true => exact absurd (Nat.ble_eq.mp h0) h
      simp [h, hb]
  | postBondA amt =>
    simp only [applyTxBool, P4IEscrow.applyTx, P4IEscrow.postBondA]
    by_cases h : amt ≤ s.workerBal
    · simp [h, Nat.ble_eq.mpr h]
    · have hb : Nat.ble amt s.workerBal = false := by
        cases h0 : Nat.ble amt s.workerBal with
        | false => rfl
        | true => exact absurd (Nat.ble_eq.mp h0) h
      simp [h, hb]
  | postBondB amt =>
    simp only [applyTxBool, P4IEscrow.applyTx, P4IEscrow.postBondB]
    by_cases h : amt ≤ s.verifierBal
    · simp [h, Nat.ble_eq.mpr h]
    · have hb : Nat.ble amt s.verifierBal = false := by
        cases h0 : Nat.ble amt s.verifierBal with
        | false => rfl
        | true => exact absurd (Nat.ble_eq.mp h0) h
      simp [h, hb]
  | unbondA amt =>
    simp only [applyTxBool, P4IEscrow.applyTx, P4IEscrow.unbondA]
    by_cases h : s.escrowLocked = 0 ∧ amt ≤ s.bondA
    · simp [h, bAnd, Nat.ble_eq.mpr h.2]
    · have hb : bAnd (Nat.beq s.escrowLocked Nat.zero) (Nat.ble amt s.bondA) = false := by
        cases h0 : bAnd (Nat.beq s.escrowLocked Nat.zero) (Nat.ble amt s.bondA) with
        | false => rfl
        | true =>
          have ⟨h1, h2⟩ := (bAnd_eq_true _ _).mp h0
          exact absurd ⟨Nat.beq_eq.mp h1, Nat.ble_eq.mp h2⟩ h
      simp [h, hb]
  | unbondB amt =>
    simp only [applyTxBool, P4IEscrow.applyTx, P4IEscrow.unbondB]
    by_cases h : s.escrowLocked = 0 ∧ amt ≤ s.bondB
    · simp [h, bAnd, Nat.ble_eq.mpr h.2]
    · have hb : bAnd (Nat.beq s.escrowLocked Nat.zero) (Nat.ble amt s.bondB) = false := by
        cases h0 : bAnd (Nat.beq s.escrowLocked Nat.zero) (Nat.ble amt s.bondB) with
        | false => rfl
        | true =>
          have ⟨h1, h2⟩ := (bAnd_eq_true _ _).mp h0
          exact absurd ⟨Nat.beq_eq.mp h1, Nat.ble_eq.mp h2⟩ h
      simp [h, hb]
  | coopSettle workerPay verifierPay burn =>
    simp only [applyTxBool, P4IEscrow.applyTx, P4IEscrow.coopSettle]
    by_cases h : workerPay + verifierPay + burn = s.escrowLocked
    · simp [h]
    · have hb : Nat.beq (workerPay + verifierPay + burn) s.escrowLocked = false := by
        cases h0 : Nat.beq (workerPay + verifierPay + burn) s.escrowLocked with
        | false => rfl
        | true => exact absurd (Nat.beq_eq.mp h0) h
      simp [h, hb]
  | timeoutRefund =>
    rfl
  | singleSlash slashA bounty =>
    simp only [applyTxBool, P4IEscrow.applyTx, P4IEscrow.singleSlash]
    by_cases h : slashA ≤ s.bondA ∧ bounty ≤ slashA
    · simp [h, bAnd, Nat.ble_eq.mpr h.1, Nat.ble_eq.mpr h.2]
    · have hb : bAnd (Nat.ble slashA s.bondA) (Nat.ble bounty slashA) = false := by
        cases h0 : bAnd (Nat.ble slashA s.bondA) (Nat.ble bounty slashA) with
        | false => rfl
        | true =>
          have ⟨h1, h2⟩ := (bAnd_eq_true _ _).mp h0
          exact absurd ⟨Nat.ble_eq.mp h1, Nat.ble_eq.mp h2⟩ h
      simp [h, hb]
  | cartelDoubleSlash slashA slashB bounty =>
    simp only [applyTxBool, P4IEscrow.applyTx, P4IEscrow.cartelDoubleSlash]
    by_cases h : slashA ≤ s.bondA ∧ slashB ≤ s.bondB ∧ bounty ≤ slashA + slashB
    · simp [h, bAnd, Nat.ble_eq.mpr h.1, Nat.ble_eq.mpr h.2.1, Nat.ble_eq.mpr h.2.2]
    · have hb : bAnd (bAnd (Nat.ble slashA s.bondA) (Nat.ble slashB s.bondB))
                     (Nat.ble bounty (slashA + slashB)) = false := by
        cases h0 : bAnd (bAnd (Nat.ble slashA s.bondA) (Nat.ble slashB s.bondB))
                        (Nat.ble bounty (slashA + slashB)) with
        | false => rfl
        | true =>
          have ⟨h12, h3⟩ := (bAnd_eq_true _ _).mp h0
          have ⟨h1, h2⟩ := (bAnd_eq_true _ _).mp h12
          exact absurd ⟨Nat.ble_eq.mp h1, Nat.ble_eq.mp h2, Nat.ble_eq.mp h3⟩ h
      simp [h, hb]
  | revealGriefForfeit party forfeit share =>
    simp only [applyTxBool, P4IEscrow.applyTx, P4IEscrow.revealGriefForfeit, partyBondBool_eq]
    by_cases h : forfeit ≤ P4IEscrow.partyBond s party ∧ share ≤ forfeit
    · simp only [h, and_self, ↓reduceIte, bAnd, Nat.ble_eq.mpr h.1, Nat.ble_eq.mpr h.2]
      cases party <;> rfl
    · have hb : bAnd (Nat.ble forfeit (P4IEscrow.partyBond s party)) (Nat.ble share forfeit) = false := by
        cases h0 : bAnd (Nat.ble forfeit (P4IEscrow.partyBond s party)) (Nat.ble share forfeit) with
        | false => rfl
        | true =>
          have ⟨h1, h2⟩ := (bAnd_eq_true _ _).mp h0
          exact absurd ⟨Nat.ble_eq.mp h1, Nat.ble_eq.mp h2⟩ h
      simp [h, hb]

theorem memNat_eq_true_iff (x : Nat) : ∀ (xs : List Nat), memNat x xs = true ↔ x ∈ xs
  | [] => by simp [memNat]
  | y :: ys => by
    change bOr (Nat.beq x y) (memNat x ys) = true ↔ x ∈ y :: ys
    rw [bOr_eq_true, Nat.beq_eq, List.mem_cons, memNat_eq_true_iff x ys]

theorem memNat_eq_false_iff (x : Nat) (xs : List Nat) : memNat x xs = false ↔ x ∉ xs := by
  constructor
  · intro h hmem
    have ht := (memNat_eq_true_iff x xs).mpr hmem
    rw [h] at ht
    cases ht
  · intro hnot
    cases h : memNat x xs with
    | false => rfl
    | true => exact absurd ((memNat_eq_true_iff x xs).mp h) hnot

theorem nodupNat_eq_true_iff : ∀ (xs : List Nat), nodupNat xs = true ↔ xs.Nodup
  | [] => by simp [nodupNat]
  | x :: xs => by
    change bAnd (bNot (memNat x xs)) (nodupNat xs) = true ↔ (x :: xs).Nodup
    rw [bAnd_eq_true, bNot_eq_true, memNat_eq_false_iff, nodupNat_eq_true_iff, List.nodup_cons]

theorem subsetNat_eq_true_iff : ∀ (xs ys : List Nat), subsetNat xs ys = true ↔ xs ⊆ ys
  | [], ys => by
    simp only [subsetNat, true_iff]
    intro a ha
    cases ha
  | x :: xs, ys => by
    change bAnd (memNat x ys) (subsetNat xs ys) = true ↔ (x :: xs) ⊆ ys
    rw [bAnd_eq_true, memNat_eq_true_iff, subsetNat_eq_true_iff]
    constructor
    · rintro ⟨hx, hxs⟩ a ha
      cases ha with
      | head => exact hx
      | tail _ htl => exact hxs htl
    · intro hsub
      exact ⟨hsub (List.Mem.head xs), fun a ha => hsub (List.Mem.tail x ha)⟩

private theorem permitted_parts (p : CustodyPayload) (h : permitted p) :
    p.warrantHash ≠ 0 ∧
    txPreconditionBool p.ledger p.tx = true ∧
    quorumBool p.workerId p.committee p.signers p.maxByzantine = true := by
  unfold permitted permittedBool at h
  rw [bAnd_eq_true, bNot_eq_true, bAnd_eq_true] at h
  rcases h with ⟨hw, htx, hq⟩
  have hwNe : p.warrantHash ≠ 0 := by
    intro heq
    rw [heq] at hw
    cases hw
  exact ⟨hwNe, htx, hq⟩

-- ============================================================================
-- Bridge Theorems to `P4IEscrowConservation` & `BFTQuorumSafety`
-- ============================================================================

/-- Any permitted payload preserves exact `P4IEscrow.totalSupply` with `supplyDrift = 0`. -/
theorem permitted_implies_conserves (p : CustodyPayload) (_h : permitted p) :
    P4IEscrow.totalSupply (P4IEscrow.applyTx p.ledger p.tx) = P4IEscrow.totalSupply p.ledger ∧
    P4IEscrow.supplyDrift p.ledger (P4IEscrow.applyTx p.ledger p.tx) = 0 := by
  have hc := P4IEscrow.applyTx_conserves p.ledger p.tx
  exact ⟨hc, P4IEscrow.supplyDrift_eq_zero_of_eq p.ledger (P4IEscrow.applyTx p.ledger p.tx) hc⟩

/-- Any permitted payload preserves irreversible burn monotonicity (`P4IEscrow`). -/
theorem permitted_implies_burned_monotone (p : CustodyPayload) (_h : permitted p) :
    p.ledger.burnedTotal ≤ (P4IEscrow.applyTx p.ledger p.tx).burnedTotal :=
  P4IEscrow.applyTx_burned_monotone p.ledger p.tx

/-- Any permitted payload carries a non-zero warrant hash commitment. -/
theorem permitted_implies_warrant_nonzero (p : CustodyPayload) (h : permitted p) :
    p.warrantHash ≠ 0 :=
  (permitted_parts p h).1

/-- Any permitted unbond transition requires `escrowLocked = 0` (anti-front-running lock). -/
theorem permitted_implies_unbond_unlocked (p : CustodyPayload) (h : permitted p) (amt : Nat)
    (hu : p.tx = .unbondA amt ∨ p.tx = .unbondB amt) :
    p.ledger.escrowLocked = 0 := by
  have htx := (permitted_parts p h).2.1
  rcases hu with hA | hB
  · rw [hA] at htx
    unfold txPreconditionBool at htx
    rw [bAnd_eq_true, bAnd_eq_true, Nat.beq_eq] at htx
    exact htx.1.1
  · rw [hB] at htx
    unfold txPreconditionBool at htx
    rw [bAnd_eq_true, bAnd_eq_true, Nat.beq_eq] at htx
    exact htx.1.1

/-- Any permitted payload satisfies `BFTQuorumSafety` committee & `>= 2/3` quorum invariants,
    including anti-self-verification (`workerId ∉ committee`) and `< 1/3` Byzantine tolerance. -/
theorem permitted_implies_quorum_invariants (p : CustodyPayload) (h : permitted p) :
    p.committee.length > 0 ∧
    p.committee.Nodup ∧
    p.signers.Nodup ∧
    p.signers ⊆ p.committee ∧
    p.workerId ∉ p.committee ∧
    p.workerId ∉ p.signers ∧
    BFTQuorumSafety.reachesQuorum p.signers.length p.committee.length ∧
    3 * p.maxByzantine < p.committee.length := by
  have hq := (permitted_parts p h).2.2
  unfold quorumBool at hq
  dsimp only at hq
  rw [bAnd_eq_true, bAnd_eq_true, bAnd_eq_true, bAnd_eq_true, bAnd_eq_true, bAnd_eq_true,
      bNot_eq_true, lenNat_eq_length, lenNat_eq_length, mul2_eq, mul3_eq, mul3_eq] at hq
  rcases hq with ⟨hlen, hndC, hndS, hsub, hwNotC, hqr, hbyz⟩
  have hlenP : 0 < p.committee.length := (ltNat_eq_true _ _).mp hlen
  have hndCP : p.committee.Nodup := (nodupNat_eq_true_iff p.committee).mp hndC
  have hndSP : p.signers.Nodup := (nodupNat_eq_true_iff p.signers).mp hndS
  have hsubP : p.signers ⊆ p.committee := (subsetNat_eq_true_iff p.signers p.committee).mp hsub
  have hwNotCP : p.workerId ∉ p.committee := (memNat_eq_false_iff p.workerId p.committee).mp hwNotC
  have hwNotSP : p.workerId ∉ p.signers := fun hIn => hwNotCP (hsubP hIn)
  have hqrP : BFTQuorumSafety.reachesQuorum p.signers.length p.committee.length := by
    unfold BFTQuorumSafety.reachesQuorum
    exact Nat.le_of_ble_eq_true hqr
  have hbyzP : 3 * p.maxByzantine < p.committee.length := (ltNat_eq_true _ _).mp hbyz
  exact ⟨hlenP, hndCP, hndSP, hsubP, hwNotCP, hwNotSP, hqrP, hbyzP⟩

/-- Any permitted payload's committee cannot finalize conflicting `MATCH` / `MISMATCH`
    verdicts under up to `p.maxByzantine` Byzantine faults (`BFTQuorumSafety`). -/
theorem permitted_implies_bft_safety (p : CustodyPayload) (h : permitted p)
    (B : List Nat) (hBsub : B ⊆ p.committee) (hBlen : B.length ≤ p.maxByzantine)
    (voted : Nat → BFTQuorumSafety.Verdict → Prop)
    (hHonest : BFTQuorumSafety.HonestNoEquivocation B voted) :
    ¬ (BFTQuorumSafety.HasQuorum p.committee voted BFTQuorumSafety.Verdict.MATCH ∧
       BFTQuorumSafety.HasQuorum p.committee voted BFTQuorumSafety.Verdict.MISMATCH) := by
  have hByzBound := (permitted_implies_quorum_invariants p h).2.2.2.2.2.2.2
  have hByz : 3 * B.length < p.committee.length := by omega
  exact BFTQuorumSafety.no_conflicting_finalization p.committee B voted hBsub hByz hHonest

/-- Tiny kernel-level conjunction intro for `bAnd` (zero `rw`/`congrArg` bloat). -/
theorem bAnd_true {a b : Bool} (ha : a = true) (hb : b = true) : bAnd a b = true :=
  Eq.rec (motive := fun x _ => bAnd x b = true)
    (Eq.rec (motive := fun y _ => bAnd true y = true) rfl (Eq.symm hb))
    (Eq.symm ha)

/-- Structured introduction rule for `permitted p` from per-clause `by decide` checks.
    Allows each clause to be discharged independently by kernel `by decide` within
    the RV32 chip's 96 KB per-declaration arena while preserving `derived[]` (zero axioms). -/
theorem permitted_intro (p : CustodyPayload)
    (hW : bNot (Nat.beq p.warrantHash Nat.zero) = true)
    (hTx : txPreconditionBool p.ledger p.tx = true)
    (hLen : ltNat Nat.zero (lenNat p.committee) = true)
    (hNdC : nodupNat p.committee = true)
    (hNdS : nodupNat p.signers = true)
    (hSub : subsetNat p.signers p.committee = true)
    (hWOut : bNot (memNat p.workerId p.committee) = true)
    (hQr : Nat.ble (mul2 (lenNat p.committee)) (mul3 (lenNat p.signers)) = true)
    (hByz : ltNat (mul3 p.maxByzantine) (lenNat p.committee) = true) :
    permitted p :=
  bAnd_true hW
    (bAnd_true hTx
      (bAnd_true hLen
        (bAnd_true hNdC
          (bAnd_true hNdS
            (bAnd_true hSub
              (bAnd_true hWOut
                (bAnd_true hQr hByz)))))))

-- ============================================================================
-- Non-Vacuity Concrete Witness (Pure Kernel `by decide`)
-- ============================================================================

def samplePermittedPayload : CustodyPayload :=
  { ledger :=
      { buyerBal := 90000
        workerBal := 10000
        verifierBal := 10000
        challengerBal := 0
        escrowLocked := 10000
        bondA := 40000
        bondB := 40000
        burnedTotal := 0 }
    tx := .coopSettle 7000 2500 500
    workerId := 10
    committee := [1, 2, 3, 4]
    signers := [1, 2, 3]
    maxByzantine := 1
    warrantHash := 0x123456789abcdef }

theorem sample_payload_permitted : permitted samplePermittedPayload := by
  decide

end LeanifyCustody
