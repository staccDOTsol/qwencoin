/-
  leanify/solana/Lamport.lean — Exact u128 lamport conservation slice (Workstream 6.3, spec/02 §5)

  Pinned Agave semantics:
    - solana-transaction-context 4.4.2: TransactionContext::pop lamport conservation check
      (sum of pre-instruction account balances == sum of post-instruction account balances).

  Defines:
    - spec_step:    exact mathematical Nat sums across pre/post account balances (mod 2^128)
    - circuit_step: exact transcription of leanify/fw/steps/solana/lamport_step.h
                    using (uint64_t hi, uint64_t lo) carry-addition
    - theorem circuit_step_eq_spec_step : circuit_step = spec_step
    - theorem conservation_exact_no_overflow : for n < 2^64 (including all n <= 256),
                    (circuit_step inp).conserved = (sumNat inp.pre == sumNat inp.post)
-/

namespace Leanify.Solana.Lamport

structure LamportInput where
  pre  : List UInt64
  post : List UInt64
  deriving Repr, DecidableEq

structure LamportOutput where
  conserved : Bool
  preHi     : UInt64
  preLo     : UInt64
  postHi    : UInt64
  postLo    : UInt64
  deriving Repr, DecidableEq

-- ===========================================================================
-- Specification (exact mathematical Nat sums)
-- ===========================================================================

def sumNat : List UInt64 → Nat
  | []      => 0
  | x :: xs => x.toNat + sumNat xs

def spec_step (inp : LamportInput) : LamportOutput :=
  let preS  := sumNat inp.pre % 2 ^ 128
  let postS := sumNat inp.post % 2 ^ 128
  { conserved := preS == postS
    preHi     := UInt64.ofNat (preS / 2 ^ 64)
    preLo     := UInt64.ofNat (preS % 2 ^ 64)
    postHi    := UInt64.ofNat (postS / 2 ^ 64)
    postLo    := UInt64.ofNat (postS % 2 ^ 64) }

-- ===========================================================================
-- Circuit (exact transcription of leanify/fw/steps/solana/lamport_step.h)
-- ===========================================================================

def add128Step (acc : UInt64 × UInt64) (v : UInt64) : UInt64 × UInt64 :=
  let nlo := acc.2 + v
  let nhi := if nlo < acc.2 then acc.1 + 1 else acc.1
  (nhi, nlo)

def sum128Circuit (xs : List UInt64) : UInt64 × UInt64 :=
  xs.foldl add128Step (0, 0)

def circuit_step (inp : LamportInput) : LamportOutput :=
  let preR  := sum128Circuit inp.pre
  let postR := sum128Circuit inp.post
  { conserved := preR.1 == postR.1 && preR.2 == postR.2
    preHi     := preR.1
    preLo     := preR.2
    postHi    := postR.1
    postLo    := postR.2 }

-- ===========================================================================
-- Equivalence Proofs (core Lean 4, no sorry/native_decide/bv_decide)
-- ===========================================================================

private theorem u64_lt (x : UInt64) : x.toNat < 2 ^ 64 := x.toBitVec.isLt

private theorem u64_ext_nat {a b : UInt64} (h : a.toNat = b.toNat) : a = b :=
  UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)

private theorem pairVal_add128Step (acc : UInt64 × UInt64) (v : UInt64) :
    ((add128Step acc v).1.toNat * 2 ^ 64 + (add128Step acc v).2.toNat) =
    ((acc.1.toNat * 2 ^ 64 + acc.2.toNat) + v.toNat) % 2 ^ 128 := by
  unfold add128Step
  have h1 := u64_lt acc.1
  have h2 := u64_lt acc.2
  have hv := u64_lt v
  have hadd : (acc.2 + v).toNat = (acc.2.toNat + v.toNat) % 2 ^ 64 := UInt64.toNat_add acc.2 v
  have hlt_iff : ((acc.2 + v) < acc.2) ↔ (acc.2 + v).toNat < acc.2.toNat := Iff.rfl
  by_cases h : acc.2 + v < acc.2
  · simp only [h, ↓reduceIte]
    have hcarry : (acc.2 + v).toNat < acc.2.toNat := hlt_iff.mp h
    have hhi : (acc.1 + 1).toNat = (acc.1.toNat + 1) % 2 ^ 64 := by
      rw [UInt64.toNat_add]; rfl
    rw [hhi, hadd]
    rw [hadd] at hcarry
    omega
  · simp only [h, ↓reduceIte]
    have hnocarry : ¬ ((acc.2 + v).toNat < acc.2.toNat) := fun hc => h (hlt_iff.mpr hc)
    rw [hadd] at hnocarry ⊢
    omega

private theorem foldl_add128 (xs : List UInt64) (acc : UInt64 × UInt64) :
    let r := xs.foldl add128Step acc
    r.1.toNat * 2 ^ 64 + r.2.toNat =
      (acc.1.toNat * 2 ^ 64 + acc.2.toNat + sumNat xs) % 2 ^ 128 := by
  induction xs generalizing acc with
  | nil =>
    simp only [List.foldl_nil, sumNat, Nat.add_zero]
    have h1 := u64_lt acc.1
    have h2 := u64_lt acc.2
    exact (Nat.mod_eq_of_lt (by omega)).symm
  | cons x xs ih =>
    simp only [List.foldl_cons, sumNat]
    rw [ih (add128Step acc x), pairVal_add128Step]
    rw [Nat.mod_add_mod]
    have hassoc : acc.1.toNat * 2 ^ 64 + acc.2.toNat + x.toNat + sumNat xs =
        acc.1.toNat * 2 ^ 64 + acc.2.toNat + (x.toNat + sumNat xs) := by omega
    rw [hassoc]

private theorem sum128Circuit_val (xs : List UInt64) :
    (sum128Circuit xs).1.toNat * 2 ^ 64 + (sum128Circuit xs).2.toNat = sumNat xs % 2 ^ 128 := by
  unfold sum128Circuit
  have h := foldl_add128 xs (0, 0)
  simpa using h

private theorem sum128Circuit_hi (xs : List UInt64) :
    (sum128Circuit xs).1 = UInt64.ofNat ((sumNat xs % 2 ^ 128) / 2 ^ 64) := by
  apply u64_ext_nat
  have hv := sum128Circuit_val xs
  have h1 := u64_lt (sum128Circuit xs).1
  have h2 := u64_lt (sum128Circuit xs).2
  rw [UInt64.toNat_ofNat']
  have hlt : (sumNat xs % 2 ^ 128) / 2 ^ 64 < 2 ^ 64 := by omega
  rw [Nat.mod_eq_of_lt hlt]
  omega

private theorem sum128Circuit_lo (xs : List UInt64) :
    (sum128Circuit xs).2 = UInt64.ofNat ((sumNat xs % 2 ^ 128) % 2 ^ 64) := by
  apply u64_ext_nat
  have hv := sum128Circuit_val xs
  have h1 := u64_lt (sum128Circuit xs).1
  have h2 := u64_lt (sum128Circuit xs).2
  rw [UInt64.toNat_ofNat']
  have hlt : (sumNat xs % 2 ^ 128) % 2 ^ 64 < 2 ^ 64 := by omega
  rw [Nat.mod_eq_of_lt hlt]
  omega

theorem circuit_step_eq_spec_step : circuit_step = spec_step := by
  funext inp
  unfold circuit_step spec_step
  have hpreH := sum128Circuit_hi inp.pre
  have hpreL := sum128Circuit_lo inp.pre
  have hpostH := sum128Circuit_hi inp.post
  have hpostL := sum128Circuit_lo inp.post
  have hpreV := sum128Circuit_val inp.pre
  have hpostV := sum128Circuit_val inp.post
  have h1 := u64_lt (sum128Circuit inp.pre).1
  have h2 := u64_lt (sum128Circuit inp.pre).2
  have h3 := u64_lt (sum128Circuit inp.post).1
  have h4 := u64_lt (sum128Circuit inp.post).2
  have hbool :
      ((sum128Circuit inp.pre).1 == (sum128Circuit inp.post).1 &&
       (sum128Circuit inp.pre).2 == (sum128Circuit inp.post).2) =
      (sumNat inp.pre % 2 ^ 128 == sumNat inp.post % 2 ^ 128) := by
    apply Bool.eq_iff_iff.mpr
    simp only [Bool.and_eq_true, beq_iff_eq]
    constructor
    · rintro ⟨ha, hb⟩
      rw [← hpreV, ← hpostV, ha, hb]
    · intro heq
      rw [← hpreV, ← hpostV] at heq
      constructor <;> apply u64_ext_nat <;> omega
  dsimp only
  rw [hbool, hpreH, hpreL, hpostH, hpostL]

theorem sumNat_lt_two_pow_128 (xs : List UInt64) (h : xs.length < 2 ^ 64) :
    sumNat xs < 2 ^ 128 := by
  have hbound : ∀ ys : List UInt64, sumNat ys ≤ ys.length * (2 ^ 64 - 1) := by
    intro ys
    induction ys with
    | nil => simp [sumNat]
    | cons y ys ih =>
      simp only [sumNat, List.length_cons]
      have hy := u64_lt y
      rw [Nat.add_mul, Nat.one_mul]
      omega
  have hb := hbound xs
  have hmul : xs.length * (2 ^ 64 - 1) ≤ (2 ^ 64 - 1) * (2 ^ 64 - 1) :=
    Nat.mul_le_mul_right _ (Nat.le_sub_one_of_lt h)
  omega

theorem conservation_exact_no_overflow (inp : LamportInput)
    (hpre : inp.pre.length < 2 ^ 64) (hpost : inp.post.length < 2 ^ 64) :
    (circuit_step inp).conserved = (sumNat inp.pre == sumNat inp.post) := by
  rw [circuit_step_eq_spec_step]
  unfold spec_step
  have hp1 := sumNat_lt_two_pow_128 inp.pre hpre
  have hp2 := sumNat_lt_two_pow_128 inp.post hpost
  simp [Nat.mod_eq_of_lt hp1, Nat.mod_eq_of_lt hp2]

end Leanify.Solana.Lamport
