/-!
# `p4i` Native Market — Settlement Split, Spend-Cap Vouchers, Spot Curve, 1-Pass Prefill

Pure Lean 4 core (no Mathlib, no imports). Machine-checked properties of the
native `pay4inference` market:

1. Exact-integer conservation of the 75/15/10 split (protocol fee split 60/40
   PoL / QWork-miner), for ALL `spot : Nat`.
2. Slash buyer protection: slashed job refunds 100% and charges no protocol fee.
3. Spend-cap voucher monotonicity and non-overdraft over arbitrary ticket sequences.
4. Dynamic spot curve: idle load clears at the 25-sat floor; price is monotone in load.
5. 1-pass prefill argmax check is bit-exact equivalent to sequential autoregressive
   re-execution (induction over `List Nat`).

Scope: abstract integer / list model only. Does not cover signatures, networking,
hardware determinism of the real model, or market value.
-/

namespace P4INativeMarket

-- ============================================================================
-- 1. Exact-integer 75/15/10 split (protocol fee split 60/40 PoL/miner)
-- ============================================================================

/-- Verifier bounty: 15% (floor). -/
def verifierShare (spot : Nat) : Nat := spot * 15 / 100

/-- Protocol fee: 10% (floor). -/
def protocolFee (spot : Nat) : Nat := spot * 10 / 100

/-- PoL liquidity crank: 60% of protocol fee (floor). -/
def polShare (spot : Nat) : Nat := protocolFee spot * 60 / 100

/-- QWork-miner crank: exact remainder of protocol fee (no rounding drift). -/
def minerShare (spot : Nat) : Nat := protocolFee spot - polShare spot

/-- Worker: exact remainder (>= 75% floor). -/
def workerShare (spot : Nat) : Nat := spot - verifierShare spot - protocolFee spot

theorem verifier_add_fee_le (spot : Nat) : verifierShare spot + protocolFee spot ≤ spot := by
  unfold verifierShare protocolFee
  omega

theorem pol_le_fee (spot : Nat) : polShare spot ≤ protocolFee spot := by
  unfold polShare
  omega

/-- `pol + miner = protocol_fee` exactly. -/
theorem pol_add_miner_eq_fee (spot : Nat) :
    polShare spot + minerShare spot = protocolFee spot := by
  unfold minerShare
  have := pol_le_fee spot
  omega

/-- Exact conservation: `worker + verifier + pol + miner = spot`, zero rounding drift. -/
theorem split_conserves (spot : Nat) :
    workerShare spot + verifierShare spot + polShare spot + minerShare spot = spot := by
  have h1 := pol_add_miner_eq_fee spot
  have h2 := verifier_add_fee_le spot
  unfold workerShare
  omega

/-- Worker receives at least 75% (floor) of spot. -/
theorem worker_ge_75 (spot : Nat) : spot * 75 / 100 ≤ workerShare spot := by
  unfold workerShare verifierShare protocolFee
  omega

/-- Worker receives at most 75% + 2 sats of rounding dust (remainders go to worker). -/
theorem worker_le_75_plus_2 (spot : Nat) : workerShare spot ≤ spot * 75 / 100 + 2 := by
  unfold workerShare verifierShare protocolFee
  omega

/-- Concrete check at a full 100-sat unit: exactly 75/15/6/4. -/
theorem split_100 :
    (workerShare 100, verifierShare 100, polShare 100, minerShare 100) = (75, 15, 6, 4) := by
  decide

/-- Concrete check at the 25-sat floor price (sums to 25). -/
theorem split_25_sum :
    workerShare 25 + verifierShare 25 + polShare 25 + minerShare 25 = 25 := by
  decide

/-- Settlement record. -/
structure Settlement where
  worker      : Nat
  verifier    : Nat
  pol         : Nat
  miner       : Nat
  buyerRefund : Nat
  deriving Repr, DecidableEq

def Settlement.protocolFee (r : Settlement) : Nat := r.pol + r.miner

def Settlement.total (r : Settlement) : Nat :=
  r.worker + r.verifier + r.pol + r.miner + r.buyerRefund

/-- Settle an escrowed job of `spot` sats: honest => split, slashed => full refund. -/
def settle (honest : Bool) (spot : Nat) : Settlement :=
  if honest then
    { worker := workerShare spot, verifier := verifierShare spot,
      pol := polShare spot, miner := minerShare spot, buyerRefund := 0 }
  else
    { worker := 0, verifier := 0, pol := 0, miner := 0, buyerRefund := spot }

/-- Honest settlement: protocol fee equals `pol + miner`, equals 10% floor. -/
theorem settle_honest_fee (spot : Nat) :
    (settle true spot).protocolFee = protocolFee spot := by
  simp only [settle, ite_true, Settlement.protocolFee]
  exact pol_add_miner_eq_fee spot

/-- Slash buyer protection: `buyer_refund = spot` and `protocol_fee = 0`. -/
theorem slash_refunds_buyer (spot : Nat) :
    (settle false spot).buyerRefund = spot ∧ (settle false spot).protocolFee = 0 := by
  simp [settle, Settlement.protocolFee]

/-- On slash nobody but the buyer receives anything. -/
theorem slash_pays_nobody_else (spot : Nat) :
    (settle false spot).worker = 0 ∧ (settle false spot).verifier = 0 ∧
    (settle false spot).pol = 0 ∧ (settle false spot).miner = 0 := by
  simp [settle]

/-- Every settlement (honest or slashed) conserves the escrow exactly. -/
theorem settle_conserves (honest : Bool) (spot : Nat) :
    (settle honest spot).total = spot := by
  cases honest
  · simp [settle, Settlement.total]
  · have := split_conserves spot
    simp only [settle, ite_true, Settlement.total]
    omega

-- ============================================================================
-- 2. Spend-cap voucher monotonicity and non-overdraft
-- ============================================================================

/-- Buyer-signed cumulative spend-cap voucher state. -/
structure Voucher where
  cap   : Nat
  spent : Nat
  nonce : Nat
  deriving Repr, DecidableEq

/-- Ticket: strictly newer nonce, cumulative spent claim. -/
structure Ticket where
  nonce : Nat
  spent : Nat
  deriving Repr, DecidableEq

/-- Ticket validity: `nonce_{i+1} > nonce_i`, `spent` non-decreasing, `spent <= cap`. -/
def Valid (v : Voucher) (t : Ticket) : Prop :=
  v.nonce < t.nonce ∧ v.spent ≤ t.spent ∧ t.spent ≤ v.cap

instance (v : Voucher) (t : Ticket) : Decidable (Valid v t) := by
  unfold Valid; exact inferInstance

/-- Fail-closed application: invalid ticket leaves the state unchanged. -/
def apply (v : Voucher) (t : Ticket) : Voucher :=
  if Valid v t then { v with spent := t.spent, nonce := t.nonce } else v

def applyAll (v : Voucher) : List Ticket → Voucher
  | []      => v
  | t :: ts => applyAll (apply v t) ts

/-- Well-formed voucher: never overdrawn. -/
def WF (v : Voucher) : Prop := v.spent ≤ v.cap

theorem apply_cap (v : Voucher) (t : Ticket) : (apply v t).cap = v.cap := by
  unfold apply; split <;> rfl

theorem apply_wf (v : Voucher) (t : Ticket) (h : WF v) : WF (apply v t) := by
  unfold apply WF at *
  split
  · rename_i hv; exact hv.2.2
  · exact h

theorem apply_spent_mono (v : Voucher) (t : Ticket) : v.spent ≤ (apply v t).spent := by
  unfold apply
  split
  · rename_i hv; exact hv.2.1
  · exact Nat.le_refl _

theorem apply_nonce_mono (v : Voucher) (t : Ticket) : v.nonce ≤ (apply v t).nonce := by
  unfold apply
  split
  · rename_i hv; exact Nat.le_of_lt hv.1
  · exact Nat.le_refl _

/-- Non-overdraft: for ANY ticket sequence, `spent <= cap` is preserved (induction). -/
theorem applyAll_wf (ts : List Ticket) : ∀ (v : Voucher), WF v → WF (applyAll v ts) := by
  induction ts with
  | nil => intro v h; exact h
  | cons t ts ih => intro v h; exact ih _ (apply_wf v t h)

theorem applyAll_cap (ts : List Ticket) : ∀ (v : Voucher), (applyAll v ts).cap = v.cap := by
  induction ts with
  | nil => intro v; rfl
  | cons t ts ih => intro v; simp only [applyAll]; rw [ih, apply_cap]

theorem applyAll_spent_mono (ts : List Ticket) :
    ∀ (v : Voucher), v.spent ≤ (applyAll v ts).spent := by
  induction ts with
  | nil => intro v; exact Nat.le_refl _
  | cons t ts ih =>
    intro v
    exact Nat.le_trans (apply_spent_mono v t) (ih (apply v t))

theorem applyAll_nonce_mono (ts : List Ticket) :
    ∀ (v : Voucher), v.nonce ≤ (applyAll v ts).nonce := by
  induction ts with
  | nil => intro v; exact Nat.le_refl _
  | cons t ts ih =>
    intro v
    exact Nat.le_trans (apply_nonce_mono v t) (ih (apply v t))

/-- Headline: from a fresh voucher, no ticket sequence can overdraft `cap`. -/
theorem no_overdraft (cap : Nat) (ts : List Ticket) :
    (applyAll ⟨cap, 0, 0⟩ ts).spent ≤ cap := by
  have h := applyAll_wf ts ⟨cap, 0, 0⟩ (Nat.zero_le _)
  have hc := applyAll_cap ts ⟨cap, 0, 0⟩
  unfold WF at h
  rw [hc] at h
  exact h

/-- Replay protection: an already-accepted ticket cannot be re-applied. -/
theorem replay_rejected (v : Voucher) (t : Ticket) (h : Valid v t) :
    apply (apply v t) t = apply v t := by
  have hn : ¬ Valid (apply v t) t := by
    have : apply v t = { v with spent := t.spent, nonce := t.nonce } := by
      unfold apply; simp [h]
    rw [this]
    intro hv
    exact Nat.lt_irrefl _ hv.1
  unfold apply at *
  simp_all

/-- A ticket exceeding the cap is rejected (state unchanged). -/
theorem over_cap_rejected (v : Voucher) (t : Ticket) (h : v.cap < t.spent) :
    apply v t = v := by
  have hn : ¬ Valid v t := fun hv => Nat.not_le_of_gt h hv.2.2
  unfold apply
  simp [hn]

-- ============================================================================
-- 3. Dynamic spot market: floor, cap and monotonicity
--    (mirrors `graph/p4i.py::compute_utilization_price_sats`, integer piecewise-linear)
-- ============================================================================

/-- Idle floor in sats. -/
def spotFloor : Nat := 25

/-- Price cap in sats (last curve anchor, load >= 200%). -/
def spotCap : Nat := 2500

/-- Integer piecewise-linear curve over load in basis points of total slots.
Anchors (bps -> sats): 0:25, 2500:50, 5000:100, 7500:250, 10000:500, 15000:1000, 20000:2500. -/
def curveBps (b : Nat) : Nat :=
  if b < 2500 then 25 + 25 * b / 2500
  else if b < 5000 then 50 + 50 * (b - 2500) / 2500
  else if b < 7500 then 100 + 150 * (b - 5000) / 2500
  else if b < 10000 then 250 + 250 * (b - 7500) / 2500
  else if b < 15000 then 500 + 500 * (b - 10000) / 5000
  else if b < 20000 then 1000 + 1500 * (b - 15000) / 5000
  else 2500

/-- Monotonicity of the curve in load: `load1 <= load2 -> curve(load1) <= curve(load2)`. -/
theorem curveBps_mono {a b : Nat} (h : a ≤ b) : curveBps a ≤ curveBps b := by
  unfold curveBps
  repeat' split
  all_goals omega

theorem curveBps_ge_floor (b : Nat) : spotFloor ≤ curveBps b := by
  unfold curveBps spotFloor
  repeat' split
  all_goals omega

theorem curveBps_le_cap (b : Nat) : curveBps b ≤ spotCap := by
  unfold curveBps spotCap
  repeat' split
  all_goals omega

/-- Anchor values hit exactly. -/
theorem curveBps_anchors :
    curveBps 0 = 25 ∧ curveBps 2500 = 50 ∧ curveBps 5000 = 100 ∧ curveBps 7500 = 250 ∧
    curveBps 10000 = 500 ∧ curveBps 15000 = 1000 ∧ curveBps 20000 = 2500 := by
  decide

/-- Clearing price from utilization: demand = active + queued jobs over `slots`.
Idle (demand 0) clears at exactly the floor; zero slots clears at the cap. -/
def price (demand slots : Nat) : Nat :=
  if demand = 0 then spotFloor
  else if slots = 0 then spotCap
  else curveBps (demand * 10000 / slots)

/-- Idle utilization achieves exactly the 25-sat floor, for any slot count. -/
theorem idle_is_floor (slots : Nat) : price 0 slots = 25 := by
  unfold price spotFloor
  simp

theorem price_ge_floor (d s : Nat) : spotFloor ≤ price d s := by
  unfold price
  split
  · exact Nat.le_refl _
  · split
    · unfold spotFloor spotCap; omega
    · exact curveBps_ge_floor _

theorem price_le_cap (d s : Nat) : price d s ≤ spotCap := by
  unfold price
  split
  · unfold spotFloor spotCap; omega
  · split
    · exact Nat.le_refl _
    · exact curveBps_le_cap _

/-- Higher utilization never lowers the clearing price. -/
theorem price_mono (s : Nat) {d1 d2 : Nat} (h : d1 ≤ d2) : price d1 s ≤ price d2 s := by
  by_cases h1 : d1 = 0
  · subst h1
    rw [idle_is_floor]
    exact price_ge_floor d2 s
  · have h2 : d2 ≠ 0 := by omega
    unfold price
    simp only [h1, h2, ite_false]
    split
    · exact Nat.le_refl _
    · apply curveBps_mono
      exact Nat.div_le_div_right (Nat.mul_le_mul_right 10000 h)

/-- With a fixed slot count, price is also monotone in the raw load (active + queue). -/
theorem price_mono_split (a1 q1 a2 q2 s : Nat) (h : a1 + q1 ≤ a2 + q2) :
    price (a1 + q1) s ≤ price (a2 + q2) s :=
  price_mono s h

-- ============================================================================
-- 4. 1-pass prefill argmax == sequential autoregressive re-execution
-- ============================================================================

/-- Sequential autoregressive greedy decoding: `n` steps of deterministic `f`
(`f` = argmax over logits of the context), feeding each token back. -/
def gen (f : List Nat → Nat) : Nat → List Nat → List Nat
  | 0,     _   => []
  | n + 1, ctx => let t := f ctx; t :: gen f n (ctx ++ [t])

theorem gen_length (f : List Nat → Nat) (n : Nat) :
    ∀ ctx, (gen f n ctx).length = n := by
  induction n with
  | zero => intro ctx; rfl
  | succ n ih => intro ctx; simp [gen, ih]

/-- 1-pass prefill check: one teacher-forced pass over `prompt ++ out` where at every
prefix `0..k-1` the argmax `f (ctx ++ out.take i)` must equal `out[i]`. -/
def prefillCheck (f : List Nat → Nat) : List Nat → List Nat → Bool
  | _,   []      => true
  | ctx, t :: ts => (f ctx == t) && prefillCheck f (ctx ++ [t]) ts

/-- Soundness and completeness: the 1-pass check passes iff the claimed output is
bit-for-bit the full sequential autoregressive re-execution. -/
theorem prefillCheck_iff (f : List Nat → Nat) :
    ∀ (out ctx : List Nat), prefillCheck f ctx out = true ↔ out = gen f out.length ctx := by
  intro out
  induction out with
  | nil => intro ctx; simp [prefillCheck, gen]
  | cons t ts ih =>
    intro ctx
    constructor
    · intro h
      simp only [prefillCheck, Bool.and_eq_true, beq_iff_eq] at h
      obtain ⟨h1, h2⟩ := h
      subst h1
      have h3 := (ih (ctx ++ [f ctx])).mp h2
      simp only [List.length_cons, gen]
      exact congrArg (List.cons (f ctx)) h3
    · intro h
      simp only [List.length_cons, gen] at h
      obtain ⟨h1, h2⟩ := List.cons.inj h
      subst h1
      simp only [prefillCheck, Bool.and_eq_true, beq_iff_eq]
      exact ⟨trivial, (ih _).mpr h2⟩

/-- Headline: if the 1-pass check passes, output equals full re-execution. -/
theorem prefill_bit_exact (f : List Nat → Nat) (out ctx : List Nat)
    (h : prefillCheck f ctx out = true) : out = gen f out.length ctx :=
  (prefillCheck_iff f out ctx).mp h

/-- Indexed form: if `f` matches the claimed output at every prefix `i < k`
(`f (ctx ++ out.take i) = out[i]`), then `out` is bit-for-bit `gen f k ctx`. -/
theorem prefill_pointwise_bit_exact (f : List Nat → Nat) :
    ∀ (k : Nat) (out ctx : List Nat), out.length = k →
      (∀ i, (h : i < out.length) → f (ctx ++ out.take i) = out[i]) →
      out = gen f k ctx := by
  intro k
  induction k with
  | zero =>
    intro out ctx hl _
    have : out = [] := List.eq_nil_of_length_eq_zero hl
    subst this; rfl
  | succ k ih =>
    intro out ctx hl hm
    cases out with
    | nil => simp at hl
    | cons t ts =>
      have h0 : f ctx = t := by
        have := hm 0 (by simp)
        simpa using this
      have hl' : ts.length = k := by simpa using hl
      have htl : ts = gen f k (ctx ++ [t]) := by
        apply ih ts (ctx ++ [t]) hl'
        intro i hi
        have := hm (i + 1) (by simp; omega)
        simpa [List.take_succ_cons, List.append_assoc] using this
      simp only [gen, h0]
      rw [← htl]

/-- Any claimed output differing from re-execution is rejected by the 1-pass check. -/
theorem prefill_rejects_divergence (f : List Nat → Nat) (out ctx : List Nat)
    (h : out ≠ gen f out.length ctx) : prefillCheck f ctx out = false := by
  cases hb : prefillCheck f ctx out
  · rfl
  · exact absurd ((prefillCheck_iff f out ctx).mp hb) h

/-- Honest worker output (`gen f n ctx`) always passes the 1-pass check. -/
theorem prefill_accepts_honest (f : List Nat → Nat) (n : Nat) (ctx : List Nat) :
    prefillCheck f ctx (gen f n ctx) = true := by
  rw [prefillCheck_iff]
  rw [gen_length]

-- ============================================================================
-- Axiom audit
-- ============================================================================

#print axioms split_conserves
#print axioms pol_add_miner_eq_fee
#print axioms worker_ge_75
#print axioms worker_le_75_plus_2
#print axioms split_100
#print axioms settle_conserves
#print axioms slash_refunds_buyer
#print axioms slash_pays_nobody_else
#print axioms applyAll_wf
#print axioms no_overdraft
#print axioms applyAll_spent_mono
#print axioms applyAll_nonce_mono
#print axioms replay_rejected
#print axioms over_cap_rejected
#print axioms idle_is_floor
#print axioms curveBps_mono
#print axioms curveBps_anchors
#print axioms price_mono
#print axioms price_mono_split
#print axioms price_ge_floor
#print axioms price_le_cap
#print axioms prefillCheck_iff
#print axioms prefill_bit_exact
#print axioms prefill_pointwise_bit_exact
#print axioms prefill_rejects_divergence
#print axioms prefill_accepts_honest

end P4INativeMarket
