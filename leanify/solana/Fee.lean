/-
  leanify/solana/Fee.lean — Agave fee calculation slice (Workstream 6.3, spec/02 §5)

  Pinned Agave crates and functions:
    - solana-fee 4.4.2:            solana_fee::calculate_signature_fee
    - solana-compute-budget 4.4.2: ComputeBudgetLimits::get_prioritization_fee
    - solana-fee-structure 4.1.0:  FeeDetails::total_fee

  Defines:
    - spec_step:    documented Agave fee semantics in unbounded Nat with u64 clamping
    - circuit_step: exact transcription of leanify/fw/steps/solana/fee_step.h
                    (3-limb base-2^32 multiply-add-divide, no u128 intrinsics)
    - theorem circuit_step_eq_spec_step : circuit_step = spec_step
-/

namespace Leanify.Solana.Fee

def U64_MAX_NAT : Nat := 18446744073709551615 -- 2^64 - 1
def U64_MAX : UInt64 := UInt64.ofNat U64_MAX_NAT
def MICRO_LAMPORTS_PER_LAMPORT_NAT : Nat := 1000000
def MICRO_LAMPORTS_PER_LAMPORT : UInt64 := 1000000

structure FeeInput where
  numTxSigs        : UInt64
  numEd25519Sigs   : UInt64
  numSecp256k1Sigs : UInt64
  numSecp256r1Sigs : UInt64
  lamportsPerSig   : UInt64
  computeUnitPrice : UInt64
  computeUnitLimit : UInt32
  deriving Repr, DecidableEq

structure FeeOutput where
  sigFee   : UInt64
  prioFee  : UInt64
  totalFee : UInt64
  deriving Repr, DecidableEq

-- ===========================================================================
-- Specification (documented Agave semantics in mathematical Nat)
-- ===========================================================================

def clampU64 (n : Nat) : UInt64 :=
  UInt64.ofNat (min n U64_MAX_NAT)

def spec_sig_fee (inp : FeeInput) : UInt64 :=
  let totalSigs :=
    min (inp.numTxSigs.toNat + inp.numEd25519Sigs.toNat +
         inp.numSecp256k1Sigs.toNat + inp.numSecp256r1Sigs.toNat) U64_MAX_NAT
  clampU64 (totalSigs * inp.lamportsPerSig.toNat)

def spec_prio_fee (price : UInt64) (limit : UInt32) : UInt64 :=
  let microFee : Nat := price.toNat * limit.toNat
  let lamportsCeil : Nat :=
    (microFee + (MICRO_LAMPORTS_PER_LAMPORT_NAT - 1)) / MICRO_LAMPORTS_PER_LAMPORT_NAT
  clampU64 lamportsCeil

def spec_step (inp : FeeInput) : FeeOutput :=
  let sf := spec_sig_fee inp
  let pf := spec_prio_fee inp.computeUnitPrice inp.computeUnitLimit
  let tf := clampU64 (sf.toNat + pf.toNat)
  { sigFee := sf, prioFee := pf, totalFee := tf }

-- ===========================================================================
-- Circuit (exact transcription of leanify/fw/steps/solana/fee_step.h)
-- ===========================================================================

def satAdd64 (a b : UInt64) : UInt64 :=
  let r := a + b
  if r < a then U64_MAX else r

def satMul64 (a b : UInt64) : UInt64 :=
  if a != 0 && b > U64_MAX / a then U64_MAX else a * b

def prioCircuit (price : UInt64) (limit : UInt32) : UInt64 :=
  let pLo : UInt64 := price &&& 0xffffffff
  let pHi : UInt64 := price >>> 32
  let lim : UInt64 := limit.toUInt64
  let loProd : UInt64 := pLo * lim
  let hiProd : UInt64 := pHi * lim
  let t0 : UInt64 := (loProd &&& 0xffffffff) + (MICRO_LAMPORTS_PER_LAMPORT - 1)
  let w0 : UInt64 := t0 &&& 0xffffffff
  let c0 : UInt64 := t0 >>> 32
  let t1 : UInt64 := (loProd >>> 32) + (hiProd &&& 0xffffffff) + c0
  let w1 : UInt64 := t1 &&& 0xffffffff
  let c1 : UInt64 := t1 >>> 32
  let w2 : UInt64 := (hiProd >>> 32) + c1
  let q2 : UInt64 := w2 / MICRO_LAMPORTS_PER_LAMPORT
  let r2 : UInt64 := w2 % MICRO_LAMPORTS_PER_LAMPORT
  let n1 : UInt64 := (r2 <<< 32) ||| w1
  let q1 : UInt64 := n1 / MICRO_LAMPORTS_PER_LAMPORT
  let r1 : UInt64 := n1 % MICRO_LAMPORTS_PER_LAMPORT
  let n0 : UInt64 := (r1 <<< 32) ||| w0
  let q0 : UInt64 := n0 / MICRO_LAMPORTS_PER_LAMPORT
  if q2 != 0 then U64_MAX else (q1 <<< 32) ||| q0

def circuit_step (inp : FeeInput) : FeeOutput :=
  let s1 := satAdd64 inp.numTxSigs inp.numEd25519Sigs
  let s2 := satAdd64 s1 inp.numSecp256k1Sigs
  let s3 := satAdd64 s2 inp.numSecp256r1Sigs
  let sf := satMul64 s3 inp.lamportsPerSig
  let pf := prioCircuit inp.computeUnitPrice inp.computeUnitLimit
  let tf := satAdd64 sf pf
  { sigFee := sf, prioFee := pf, totalFee := tf }

-- ===========================================================================
-- Equivalence Proofs (core Lean 4, no sorry/native_decide/bv_decide)
-- ===========================================================================

private theorem u64_toNat_lt (x : UInt64) : x.toNat < 2 ^ 64 := x.toBitVec.isLt

private theorem u32_toNat_lt (x : UInt32) : x.toNat < 2 ^ 32 := x.toBitVec.isLt

private theorem u64_ext_nat {a b : UInt64} (h : a.toNat = b.toNat) : a = b := by
  exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)

private theorem u64_max_toNat : U64_MAX.toNat = U64_MAX_NAT := by
  decide

private theorem clampU64_toNat (n : Nat) : (clampU64 n).toNat = min n U64_MAX_NAT := by
  unfold clampU64 U64_MAX_NAT
  rw [UInt64.toNat_ofNat']
  exact Nat.mod_eq_of_lt (by omega)

private theorem satAdd64_toNat (a b : UInt64) :
    (satAdd64 a b).toNat = min (a.toNat + b.toNat) U64_MAX_NAT := by
  unfold satAdd64
  have ha := u64_toNat_lt a
  have hb := u64_toNat_lt b
  have hadd : (a + b).toNat = (a.toNat + b.toNat) % 2 ^ 64 := UInt64.toNat_add a b
  have hlt_iff : ((a + b) < a) ↔ (a + b).toNat < a.toNat := Iff.rfl
  by_cases h : a + b < a
  · simp only [h, ↓reduceIte, u64_max_toNat]
    have h1 : (a + b).toNat < a.toNat := hlt_iff.mp h
    rw [hadd] at h1
    unfold U64_MAX_NAT
    omega
  · simp only [h, ↓reduceIte]
    have h1 : ¬ ((a + b).toNat < a.toNat) := fun hc => h (hlt_iff.mpr hc)
    rw [hadd] at h1 ⊢
    unfold U64_MAX_NAT
    omega

private theorem satAdd64_eq_clamp (a b : UInt64) :
    satAdd64 a b = clampU64 (a.toNat + b.toNat) := by
  apply u64_ext_nat
  rw [satAdd64_toNat, clampU64_toNat]

private theorem satMul64_eq_clamp (a b : UInt64) :
    satMul64 a b = clampU64 (a.toNat * b.toNat) := by
  apply u64_ext_nat
  rw [clampU64_toNat]
  unfold satMul64
  have ha := u64_toNat_lt a
  have hb := u64_toNat_lt b
  by_cases ha0 : a = 0
  · subst ha0
    simp [U64_MAX_NAT]
  · have ha_pos : 0 < a.toNat := by
      cases Nat.eq_zero_or_pos a.toNat with
      | inl h => exact absurd (u64_ext_nat h) ha0
      | inr h => exact h
    have hne : (a != 0) = true := bne_iff_ne.mpr ha0
    have hdiv : (U64_MAX / a).toNat = U64_MAX_NAT / a.toNat := by
      rw [UInt64.toNat_div, u64_max_toNat]
    by_cases hgt : b > U64_MAX / a
    · have hgt_b : decide (b > U64_MAX / a) = true := decide_eq_true hgt
      simp only [hne, hgt_b, Bool.and_self, ↓reduceIte, u64_max_toNat]
      have hgt_nat : U64_MAX_NAT / a.toNat < b.toNat := by
        rw [← hdiv]; exact hgt
      have hmul_gt : U64_MAX_NAT < a.toNat * b.toNat := by
        have h1 : U64_MAX_NAT / a.toNat + 1 ≤ b.toNat := hgt_nat
        have h2 : a.toNat * (U64_MAX_NAT / a.toNat + 1) ≤ a.toNat * b.toNat :=
          Nat.mul_le_mul_left a.toNat h1
        have h3 : U64_MAX_NAT < a.toNat * (U64_MAX_NAT / a.toNat + 1) := by
          have hd := Nat.div_add_mod U64_MAX_NAT a.toNat
          have hm := Nat.mod_lt U64_MAX_NAT ha_pos
          rw [Nat.mul_add, Nat.mul_one]
          omega
        omega
      omega
    · have hgt_b : decide (b > U64_MAX / a) = false := decide_eq_false hgt
      simp only [hne, hgt_b, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
      have hle_nat : b.toNat ≤ U64_MAX_NAT / a.toNat := by
        rw [← hdiv]; exact Nat.not_lt.mp hgt
      have hmul_le : a.toNat * b.toNat ≤ U64_MAX_NAT := by
        have h1 : a.toNat * b.toNat ≤ a.toNat * (U64_MAX_NAT / a.toNat) :=
          Nat.mul_le_mul_left a.toNat hle_nat
        have h2 : a.toNat * (U64_MAX_NAT / a.toNat) ≤ U64_MAX_NAT :=
          Nat.mul_div_le U64_MAX_NAT a.toNat
        omega
      rw [UInt64.toNat_mul]
      have hmod : a.toNat * b.toNat % 2 ^ 64 = a.toNat * b.toNat := by
        apply Nat.mod_eq_of_lt
        unfold U64_MAX_NAT at hmul_le
        omega
      rw [hmod]
      omega

private theorem u64_and_mask32 (x : UInt64) :
    (x &&& (0xffffffff : UInt64)).toNat = x.toNat % 2 ^ 32 := by
  have h : (0xffffffff : UInt64) = UInt64.ofNat (2 ^ 32 - 1) := by decide
  rw [h, UInt64.toNat_and, UInt64.toNat_ofNat']
  have hlt : 2 ^ 32 - 1 < 2 ^ 64 := by decide
  rw [Nat.mod_eq_of_lt hlt, Nat.and_two_pow_sub_one_eq_mod]

private theorem u64_shr32 (x : UInt64) :
    (x >>> (32 : UInt64)).toNat = x.toNat / 2 ^ 32 := by
  rw [UInt64.toNat_shiftRight]
  simp [Nat.shiftRight_eq_div_pow]

private theorem nat_mul_two_pow_or (a b k : Nat) (hb : b < 2 ^ k) :
    (a * 2 ^ k) ||| b = a * 2 ^ k + b := by
  apply Nat.eq_of_testBit_eq
  intro j
  rw [Nat.testBit_or]
  have hsum : (a * 2 ^ k + b).testBit j = if j < k then b.testBit j else a.testBit (j - k) := by
    rw [Nat.mul_comm]
    exact Nat.testBit_two_pow_mul_add a hb j
  rw [hsum]
  by_cases hj : j < k
  · simp only [hj, ↓reduceIte]
    have hmul : (a * 2 ^ k).testBit j = false := by
      have h0 : (2 ^ k * a + 0).testBit j = false := by
        rw [Nat.testBit_two_pow_mul_add a (Nat.two_pow_pos k) j]
        simp [hj]
      simpa [Nat.mul_comm] using h0
    simp [hmul]
  · simp only [hj, ↓reduceIte]
    have hb0 : b.testBit j = false := by
      apply Nat.testBit_lt_two_pow
      exact Nat.lt_of_lt_of_le hb (Nat.pow_le_pow_right (by omega) (Nat.le_of_not_lt hj))
    have hmul : (a * 2 ^ k).testBit j = a.testBit (j - k) := by
      have h0 : (2 ^ k * a + 0).testBit j = a.testBit (j - k) := by
        rw [Nat.testBit_two_pow_mul_add a (Nat.two_pow_pos k) j]
        simp [hj]
      simpa [Nat.mul_comm] using h0
    simp [hmul, hb0]

private theorem u64_shl32_or (hi lo : UInt64) (hhi : hi.toNat < 2 ^ 32) (hlo : lo.toNat < 2 ^ 32) :
    ((hi <<< (32 : UInt64)) ||| lo).toNat = hi.toNat * 2 ^ 32 + lo.toNat := by
  rw [UInt64.toNat_or, UInt64.toNat_shiftLeft]
  have h32 : (32 : UInt64).toNat % 64 = 32 := by decide
  rw [h32, Nat.shiftLeft_eq]
  have hlt : hi.toNat * 2 ^ 32 < 2 ^ 64 := by omega
  rw [Nat.mod_eq_of_lt hlt]
  exact nat_mul_two_pow_or hi.toNat lo.toNat 32 hlo

private theorem mul_lt_two_pow_64 (a b : Nat) (ha : a < 2 ^ 32) (hb : b < 2 ^ 32) :
    a * b < 2 ^ 64 := by
  have h1 : a * b ≤ (2 ^ 32 - 1) * (2 ^ 32 - 1) :=
    Nat.mul_le_mul (Nat.le_sub_one_of_lt ha) (Nat.le_sub_one_of_lt hb)
  have h2 : (2 ^ 32 - 1) * (2 ^ 32 - 1) < 2 ^ 64 := by decide
  omega

private theorem prio_math_nat (price limit : Nat)
    (hloProd : Nat) (hhiProd : Nat)
    (ht0 hw0 hc0 ht1 hw1 hc1 hw2 : Nat)
    (hq2 hr2 hn1 hq1 hr1 hn0 hq0 : Nat)
    (e_lo : hloProd = (price % 2 ^ 32) * limit)
    (e_hi : hhiProd = (price / 2 ^ 32) * limit)
    (e_t0 : ht0 = hloProd % 2 ^ 32 + 999999)
    (e_w0 : hw0 = ht0 % 2 ^ 32) (e_c0 : hc0 = ht0 / 2 ^ 32)
    (e_t1 : ht1 = hloProd / 2 ^ 32 + hhiProd % 2 ^ 32 + hc0)
    (e_w1 : hw1 = ht1 % 2 ^ 32) (e_c1 : hc1 = ht1 / 2 ^ 32)
    (e_w2 : hw2 = hhiProd / 2 ^ 32 + hc1)
    (e_q2 : hq2 = hw2 / 1000000) (e_r2 : hr2 = hw2 % 1000000)
    (e_n1 : hn1 = hr2 * 2 ^ 32 + hw1)
    (e_q1 : hq1 = hn1 / 1000000) (e_r1 : hr1 = hn1 % 1000000)
    (e_n0 : hn0 = hr1 * 2 ^ 32 + hw0)
    (e_q0 : hq0 = hn0 / 1000000) :
    hq2 * 2 ^ 64 + hq1 * 2 ^ 32 + hq0 = (price * limit + 999999) / 1000000 ∧
    hq1 < 2 ^ 32 ∧ hq0 < 2 ^ 32 := by
  have hp_split : price = (price / 2 ^ 32) * 2 ^ 32 + price % 2 ^ 32 := by omega
  have hprod_split : price * limit = hhiProd * 2 ^ 32 + hloProd := by
    calc price * limit
      _ = ((price / 2 ^ 32) * 2 ^ 32 + price % 2 ^ 32) * limit := by rw [← hp_split]
      _ = (price / 2 ^ 32) * 2 ^ 32 * limit + (price % 2 ^ 32) * limit := Nat.add_mul ..
      _ = (price / 2 ^ 32) * limit * 2 ^ 32 + (price % 2 ^ 32) * limit := by rw [Nat.mul_right_comm]
      _ = hhiProd * 2 ^ 32 + hloProd := by rw [← e_hi, ← e_lo]
  have hN : hw2 * 2 ^ 64 + hw1 * 2 ^ 32 + hw0 = price * limit + 999999 := by omega
  have hrem_lt : hn0 % 1000000 < 1000000 := Nat.mod_lt _ (by decide)
  have d2 : hw2 = hq2 * 1000000 + hr2 := by rw [e_q2, e_r2]; exact (Nat.div_add_mod' hw2 1000000).symm
  have d1 : hn1 = hq1 * 1000000 + hr1 := by rw [e_q1, e_r1]; exact (Nat.div_add_mod' hn1 1000000).symm
  have d0 : hn0 = hq0 * 1000000 + hn0 % 1000000 := by rw [e_q0]; exact (Nat.div_add_mod' hn0 1000000).symm
  have hfull : (hq2 * 2 ^ 64 + hq1 * 2 ^ 32 + hq0) * 1000000 + hn0 % 1000000 =
      price * limit + 999999 := by
    calc (hq2 * 2 ^ 64 + hq1 * 2 ^ 32 + hq0) * 1000000 + hn0 % 1000000
      _ = hq2 * 1000000 * 2 ^ 64 + hq1 * 1000000 * 2 ^ 32 + (hq0 * 1000000 + hn0 % 1000000) := by
            simp only [Nat.add_mul, Nat.mul_right_comm, Nat.add_assoc]
      _ = hq2 * 1000000 * 2 ^ 64 + hq1 * 1000000 * 2 ^ 32 + hn0 := by rw [← d0]
      _ = hq2 * 1000000 * 2 ^ 64 + (hq1 * 1000000 + hr1) * 2 ^ 32 + hw0 := by
            rw [e_n0, Nat.add_mul]; simp only [Nat.add_assoc]
      _ = hq2 * 1000000 * 2 ^ 64 + hn1 * 2 ^ 32 + hw0 := by rw [← d1]
      _ = (hq2 * 1000000 + hr2) * 2 ^ 64 + hw1 * 2 ^ 32 + hw0 := by
            have hpow : 2 ^ 32 * 2 ^ 32 = 2 ^ 64 := by rw [← Nat.pow_add]
            rw [e_n1, Nat.add_mul, Nat.mul_assoc hr2, hpow, Nat.add_mul]; simp only [Nat.add_assoc]
      _ = hw2 * 2 ^ 64 + hw1 * 2 ^ 32 + hw0 := by rw [← d2]
      _ = price * limit + 999999 := hN
  have hQ : hq2 * 2 ^ 64 + hq1 * 2 ^ 32 + hq0 = (price * limit + 999999) / 1000000 := by
    rw [← hfull, Nat.add_comm ((hq2 * 2 ^ 64 + hq1 * 2 ^ 32 + hq0) * 1000000),
        Nat.add_mul_div_right _ _ (by decide : 0 < 1000000),
        Nat.div_eq_of_lt hrem_lt, Nat.zero_add]
  have hr2_lt : hr2 < 1000000 := by rw [e_r2]; exact Nat.mod_lt _ (by decide)
  have hw1_lt : hw1 < 2 ^ 32 := by rw [e_w1]; exact Nat.mod_lt _ (by decide)
  have hr1_lt : hr1 < 1000000 := by rw [e_r1]; exact Nat.mod_lt _ (by decide)
  have hw0_lt : hw0 < 2 ^ 32 := by rw [e_w0]; exact Nat.mod_lt _ (by decide)
  have hq1_lt : hq1 < 2 ^ 32 := by
    rw [e_q1, e_n1]
    have hlt : hr2 * 2 ^ 32 + hw1 < 1000000 * 2 ^ 32 := by
      have : hr2 + 1 ≤ 1000000 := hr2_lt
      have h1 : (hr2 + 1) * 2 ^ 32 ≤ 1000000 * 2 ^ 32 := Nat.mul_le_mul_right _ this
      rw [Nat.add_mul, Nat.one_mul] at h1
      exact Nat.lt_of_lt_of_le (Nat.add_lt_add_left hw1_lt _) h1
    exact Nat.div_lt_of_lt_mul hlt
  have hq0_lt : hq0 < 2 ^ 32 := by
    rw [e_q0, e_n0]
    have hlt : hr1 * 2 ^ 32 + hw0 < 1000000 * 2 ^ 32 := by
      have : hr1 + 1 ≤ 1000000 := hr1_lt
      have h1 : (hr1 + 1) * 2 ^ 32 ≤ 1000000 * 2 ^ 32 := Nat.mul_le_mul_right _ this
      rw [Nat.add_mul, Nat.one_mul] at h1
      exact Nat.lt_of_lt_of_le (Nat.add_lt_add_left hw0_lt _) h1
    exact Nat.div_lt_of_lt_mul hlt
  exact ⟨hQ, hq1_lt, hq0_lt⟩

private theorem prioCircuit_eq_spec (price : UInt64) (limit : UInt32) :
    prioCircuit price limit = spec_prio_fee price limit := by
  apply u64_ext_nat
  unfold spec_prio_fee
  rw [clampU64_toNat]
  unfold prioCircuit
  dsimp only
  have hD_u64 : MICRO_LAMPORTS_PER_LAMPORT.toNat = 1000000 := by decide
  have hDm1_u64 : (MICRO_LAMPORTS_PER_LAMPORT - 1).toNat = 999999 := by decide
  have hprice := u64_toNat_lt price
  have hlimit := u32_toNat_lt limit
  have hpLo : (price &&& 0xffffffff).toNat = price.toNat % 2 ^ 32 := u64_and_mask32 price
  have hpHi : (price >>> 32).toNat = price.toNat / 2 ^ 32 := u64_shr32 price
  have hlim : limit.toUInt64.toNat = limit.toNat := UInt32.toNat_toUInt64 limit
  generalize hlo_def : (price &&& 0xffffffff) * limit.toUInt64 = loProd
  generalize hhi_def : (price >>> 32) * limit.toUInt64 = hiProd
  have hloProd : loProd.toNat = (price.toNat % 2 ^ 32) * limit.toNat := by
    rw [← hlo_def, UInt64.toNat_mul, hpLo, hlim]
    exact Nat.mod_eq_of_lt (mul_lt_two_pow_64 _ _ (by omega) hlimit)
  have hhiProd : hiProd.toNat = (price.toNat / 2 ^ 32) * limit.toNat := by
    rw [← hhi_def, UInt64.toNat_mul, hpHi, hlim]
    exact Nat.mod_eq_of_lt (mul_lt_two_pow_64 _ _ (by omega) hlimit)
  clear hlo_def hhi_def hpLo hpHi hlim
  generalize ht0_def : (loProd &&& 0xffffffff) + (MICRO_LAMPORTS_PER_LAMPORT - 1) = t0
  have ht0 : t0.toNat = loProd.toNat % 2 ^ 32 + 999999 := by
    rw [← ht0_def, UInt64.toNat_add, u64_and_mask32, hDm1_u64]
    exact Nat.mod_eq_of_lt (by omega)
  clear ht0_def
  generalize hw0_def : t0 &&& 0xffffffff = w0
  generalize hc0_def : t0 >>> 32 = c0
  have hw0 : w0.toNat = t0.toNat % 2 ^ 32 := by rw [← hw0_def]; exact u64_and_mask32 t0
  have hc0 : c0.toNat = t0.toNat / 2 ^ 32 := by rw [← hc0_def]; exact u64_shr32 t0
  clear hw0_def hc0_def
  generalize ht1_def : (loProd >>> 32) + (hiProd &&& 0xffffffff) + c0 = t1
  have hlo_lt := u64_toNat_lt loProd
  have hhi_lt := u64_toNat_lt hiProd
  have ht1 : t1.toNat = loProd.toNat / 2 ^ 32 + hiProd.toNat % 2 ^ 32 + c0.toNat := by
    rw [← ht1_def, UInt64.toNat_add, UInt64.toNat_add, u64_shr32, u64_and_mask32]
    have h1 : loProd.toNat / 2 ^ 32 + hiProd.toNat % 2 ^ 32 < 2 ^ 64 := by omega
    rw [Nat.mod_eq_of_lt h1]
    exact Nat.mod_eq_of_lt (by omega)
  clear ht1_def
  generalize hw1_def : t1 &&& 0xffffffff = w1
  generalize hc1_def : t1 >>> 32 = c1
  have hw1 : w1.toNat = t1.toNat % 2 ^ 32 := by rw [← hw1_def]; exact u64_and_mask32 t1
  have hc1 : c1.toNat = t1.toNat / 2 ^ 32 := by rw [← hc1_def]; exact u64_shr32 t1
  clear hw1_def hc1_def
  generalize hw2_def : (hiProd >>> 32) + c1 = w2
  have hw2 : w2.toNat = hiProd.toNat / 2 ^ 32 + c1.toNat := by
    rw [← hw2_def, UInt64.toNat_add, u64_shr32]
    exact Nat.mod_eq_of_lt (by omega)
  clear hw2_def
  generalize hq2_def : w2 / MICRO_LAMPORTS_PER_LAMPORT = q2
  generalize hr2_def : w2 % MICRO_LAMPORTS_PER_LAMPORT = r2
  have hq2 : q2.toNat = w2.toNat / 1000000 := by rw [← hq2_def, UInt64.toNat_div, hD_u64]
  have hr2 : r2.toNat = w2.toNat % 1000000 := by rw [← hr2_def, UInt64.toNat_mod, hD_u64]
  clear hq2_def hr2_def
  generalize hn1_def : (r2 <<< 32) ||| w1 = n1
  have hn1 : n1.toNat = r2.toNat * 2 ^ 32 + w1.toNat := by
    rw [← hn1_def]; exact u64_shl32_or r2 w1 (by omega) (by omega)
  clear hn1_def
  generalize hq1_def : n1 / MICRO_LAMPORTS_PER_LAMPORT = q1
  generalize hr1_def : n1 % MICRO_LAMPORTS_PER_LAMPORT = r1
  have hq1 : q1.toNat = n1.toNat / 1000000 := by rw [← hq1_def, UInt64.toNat_div, hD_u64]
  have hr1 : r1.toNat = n1.toNat % 1000000 := by rw [← hr1_def, UInt64.toNat_mod, hD_u64]
  clear hq1_def hr1_def
  generalize hn0_def : (r1 <<< 32) ||| w0 = n0
  have hn0 : n0.toNat = r1.toNat * 2 ^ 32 + w0.toNat := by
    rw [← hn0_def]; exact u64_shl32_or r1 w0 (by omega) (by omega)
  clear hn0_def
  generalize hq0_def : n0 / MICRO_LAMPORTS_PER_LAMPORT = q0
  have hq0 : q0.toNat = n0.toNat / 1000000 := by rw [← hq0_def, UInt64.toNat_div, hD_u64]
  clear hq0_def
  have ⟨hQ, hq1_lt, hq0_lt⟩ := prio_math_nat price.toNat limit.toNat
    loProd.toNat hiProd.toNat t0.toNat w0.toNat c0.toNat t1.toNat w1.toNat c1.toNat w2.toNat
    q2.toNat r2.toNat n1.toNat q1.toNat r1.toNat n0.toNat q0.toNat
    hloProd hhiProd ht0 hw0 hc0 ht1 hw1 hc1 hw2 hq2 hr2 hn1 hq1 hr1 hn0 hq0
  clear hD_u64 hDm1_u64 hprice hlimit hloProd hhiProd ht0 hw0 hc0 hlo_lt hhi_lt
        ht1 hw1 hc1 hw2 hq2 hr2 hn1 hq1 hr1 hn0 hq0
        loProd hiProd t0 w0 c0 t1 w1 c1 w2 r2 n1 r1 n0
  unfold MICRO_LAMPORTS_PER_LAMPORT_NAT U64_MAX_NAT
  have h999 : 1000000 - 1 = 999999 := rfl
  rw [h999, ← hQ]
  clear hQ h999 price limit
  by_cases hq2z : q2 = 0
  · have hq2f : (q2 != 0) = false := by rw [hq2z]; rfl
    simp only [hq2f, Bool.false_eq_true, ↓reduceIte]
    rw [u64_shl32_or q1 q0 hq1_lt hq0_lt]
    have hq2n : q2.toNat = 0 := by rw [hq2z]; rfl
    rw [hq2n]
    omega
  · have hne : (q2 != 0) = true := bne_iff_ne.mpr hq2z
    simp only [hne, ↓reduceIte, u64_max_toNat]
    have hq2_pos : 0 < q2.toNat := by
      cases Nat.eq_zero_or_pos q2.toNat with
      | inl h => exact absurd (u64_ext_nat h) hq2z
      | inr h => exact h
    unfold U64_MAX_NAT
    omega

theorem circuit_step_eq_spec_step : circuit_step = spec_step := by
  funext inp
  unfold circuit_step spec_step spec_sig_fee
  dsimp only
  have h1 := satAdd64_toNat inp.numTxSigs inp.numEd25519Sigs
  have h2 := satAdd64_toNat (satAdd64 inp.numTxSigs inp.numEd25519Sigs) inp.numSecp256k1Sigs
  have h3 := satAdd64_toNat
    (satAdd64 (satAdd64 inp.numTxSigs inp.numEd25519Sigs) inp.numSecp256k1Sigs)
    inp.numSecp256r1Sigs
  have hsig_count :
      (satAdd64 (satAdd64 (satAdd64 inp.numTxSigs inp.numEd25519Sigs)
        inp.numSecp256k1Sigs) inp.numSecp256r1Sigs).toNat =
      min (inp.numTxSigs.toNat + inp.numEd25519Sigs.toNat +
           inp.numSecp256k1Sigs.toNat + inp.numSecp256r1Sigs.toNat) U64_MAX_NAT := by
    omega
  have hsf :
      satMul64 (satAdd64 (satAdd64 (satAdd64 inp.numTxSigs inp.numEd25519Sigs)
        inp.numSecp256k1Sigs) inp.numSecp256r1Sigs) inp.lamportsPerSig =
      clampU64 (min (inp.numTxSigs.toNat + inp.numEd25519Sigs.toNat +
                     inp.numSecp256k1Sigs.toNat + inp.numSecp256r1Sigs.toNat) U64_MAX_NAT *
                inp.lamportsPerSig.toNat) := by
    rw [satMul64_eq_clamp, hsig_count]
  have hpf : prioCircuit inp.computeUnitPrice inp.computeUnitLimit =
      spec_prio_fee inp.computeUnitPrice inp.computeUnitLimit :=
    prioCircuit_eq_spec inp.computeUnitPrice inp.computeUnitLimit
  rw [hsf, hpf, satAdd64_eq_clamp]

end Leanify.Solana.Fee
