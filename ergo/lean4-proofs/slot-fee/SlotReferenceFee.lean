/-!
# SlotReferenceFee Quadratic Spam Shield & `token-wrap #694` Monotonic Share Floor

Machine-checked Lean 4 formal proofs (pure Lean 4 core/stdlib; zero external
dependencies, complete kernel-checked proofs, no custom postulates, no
compiler-trusted boolean reduction) covering two exact integer accounting laws:

1. **`SlotReferenceFee` / `EIP-8429` Quadratic Same-Window Surcharge** (unmerged
   mechanism-design proposal):
   - `casual_human_zero_surcharge`: `0` penalty for `k = 0` and `k = 1`
   - `burst_strictly_increasing`: strict increase for `base > 0` and `k >= 1`
   - `discrete_second_difference_constant_convex`: exact constant discrete second
     difference `Δ² = 2 * base` for all `k >= 1`
   - `cumulative_burst_cubic_lower_bound`: exact closed-form sum of squares
     `6 * sumSurcharge base n = base * (n - 1) * n * (2 * n - 1)` for `n >= 1`,
     implying a cubic cumulative cost barrier `3 * sumSurcharge base n >= base * (n - 1)^3`

2. **`token-wrap #694` Exact Integer Floor Share Accounting**:
   - `token_wrap_burn_monotonic_floor`: share burn (`0 < S - b`, `b <= S`) never
     reduces exact integer floor backing `E / S`
   - `token_wrap_fee_inflow_monotonic`: escrow fee inflow (`E + f`) never reduces
     exact integer floor backing `E / S`
   - `token_wrap_combined_burn_and_fee`: simultaneous fee inflow and share burn
     preserve monotonicity `shareFloor (E + f) (S - b) >= shareFloor E S`
   - Plus conservation corollaries showing exact pro-rata floor redemption and
     sufficient fee inflow strictly preserve/advance the modeled integer quotient.

Scope note: These proofs verify exact `Nat` arithmetic identities of the modeled
formulas only. They are not a smart-contract audit, deployment certification,
and carry no financial advice or market-price promise.
-/

/-! ## Section 1: `SlotReferenceFee` Quadratic Spam Shield -/

/--
Quadratic same-window surcharge law.
- `k = 0` or `k = 1` (casual human caller): `0` surcharge (`0%` penalty)
- `k >= 2` (same-window burst): `base * (k - 1) * (k - 1)`
-/
def surcharge (base k : Nat) : Nat :=
  if k <= 1 then 0 else base * (k - 1) * (k - 1)

/--
Cumulative quadratic surcharge across calls `1, 2, ..., n` in the same window.
-/
def sumSurcharge (base : Nat) : Nat → Nat
  | 0 => 0
  | n + 1 => sumSurcharge base n + surcharge base (n + 1)

/--
Capped quadratic surcharge bounded above by `cap`.
-/
def cappedSurcharge (base cap k : Nat) : Nat :=
  Nat.min cap (surcharge base k)

/--
Exact algebraic equivalence: for every `k : Nat` (including `k = 0` and `k = 1`
via saturating subtraction), `surcharge base k = base * (k - 1) * (k - 1)`.
-/
theorem surcharge_eq_sq (base k : Nat) :
    surcharge base k = base * (k - 1) * (k - 1) := by
  cases k with
  | zero =>
    change 0 = base * 0 * 0
    exact (Nat.mul_zero _).symm
  | succ m =>
    cases m with
    | zero =>
      change 0 = base * 0 * 0
      exact (Nat.mul_zero _).symm
    | succ m' =>
      unfold surcharge
      have hnot : ¬ (m' + 2 <= 1) := by
        intro h
        exact Nat.not_succ_le_zero m' (Nat.le_of_succ_le_succ h)
      exact ite_eq_right (fun h => False.elim (hnot h))

/--
Convenient shifted form for `k = m + 1`: `surcharge base (m + 1) = base * m * m`.
-/
theorem surcharge_succ (base m : Nat) :
    surcharge base (m + 1) = base * m * m := by
  rw [surcharge_eq_sq, Nat.add_sub_cancel]

/--
Exact first-difference identity:
`surcharge base (m + 2) = surcharge base (m + 1) + base * (2 * m + 1)`.
-/
theorem surcharge_first_difference (base m : Nat) :
    surcharge base (m + 2) = surcharge base (m + 1) + base * (2 * m + 1) := by
  rw [surcharge_succ base (m + 1), surcharge_succ base m]
  calc
    base * (m + 1) * (m + 1)
        = (base * m + base) * (m + 1) := by
          rw [Nat.mul_add base m 1, Nat.mul_one]
    _   = (base * m + base) * m + (base * m + base) := by
          rw [Nat.mul_add, Nat.mul_one]
    _   = (base * m * m + base * m) + (base * m + base) := by
          rw [Nat.add_mul]
    _   = base * m * m + (base * m + base * m + base) := by
          rw [Nat.add_assoc, Nat.add_assoc]
    _   = base * m * m + (base * (m + m) + base * 1) := by
          rw [← Nat.mul_add, Nat.mul_one]
    _   = base * m * m + base * (m + m + 1) := by
          rw [← Nat.mul_add]
    _   = base * m * m + base * (2 * m + 1) := by
          rw [← Nat.two_mul]

/--
Headline Theorem 1: Casual human callers making `0` or `1` call in a window
incur an exact `0` surcharge (`0%` penalty).
-/
theorem casual_human_zero_surcharge (base : Nat) :
    surcharge base 0 = 0 ∧ surcharge base 1 = 0 :=
  ⟨rfl, rfl⟩

/--
Headline Theorem 2: For any positive `base > 0` and any `k >= 1`, each
additional same-window call strictly increases the quadratic surcharge.
-/
theorem burst_strictly_increasing (base k : Nat) (hbase : base > 0) (hk : k >= 1) :
    surcharge base (k + 1) > surcharge base k := by
  cases k with
  | zero =>
    exact False.elim (Nat.not_succ_le_zero 0 hk)
  | succ m =>
    rw [surcharge_first_difference base m]
    have hstep : 0 < base * (2 * m + 1) :=
      Nat.mul_pos hbase (Nat.succ_pos (2 * m))
    exact Nat.lt_add_of_pos_right hstep

/--
Headline Theorem 3: For all `k >= 1`, the discrete second difference of
`surcharge` is an exact positive constant `Δ² = 2 * base`, establishing strict
discrete convexity whenever `base > 0`.
-/
theorem discrete_second_difference_constant_convex (base k : Nat) (hk : k >= 1) :
    surcharge base (k + 2) + surcharge base k =
      2 * surcharge base (k + 1) + 2 * base := by
  cases k with
  | zero =>
    exact False.elim (Nat.not_succ_le_zero 0 hk)
  | succ m =>
    have hstep1 : surcharge base (m + 2) = surcharge base (m + 1) + base * (2 * m + 1) :=
      surcharge_first_difference base m
    have hstep2 : surcharge base (m + 3) = surcharge base (m + 2) + base * (2 * (m + 1) + 1) :=
      surcharge_first_difference base (m + 1)
    have hlin : 2 * (m + 1) + 1 = (2 * m + 1) + 2 := by
      calc
        2 * (m + 1) + 1 = 2 * m + 2 + 1 := by rw [Nat.mul_add, Nat.mul_one]
        _ = 2 * m + (1 + 2) := by rw [Nat.add_assoc, Nat.add_comm 2 1]
        _ = (2 * m + 1) + 2 := by rw [← Nat.add_assoc]
    calc
      surcharge base (m + 3) + surcharge base (m + 1)
          = (surcharge base (m + 2) + base * (2 * (m + 1) + 1)) + surcharge base (m + 1) := by
            rw [hstep2]
      _   = (surcharge base (m + 2) + base * ((2 * m + 1) + 2)) + surcharge base (m + 1) := by
            rw [hlin]
      _   = (surcharge base (m + 2) + (base * (2 * m + 1) + base * 2)) + surcharge base (m + 1) := by
            rw [Nat.mul_add]
      _   = surcharge base (m + 2) + (base * (2 * m + 1) + surcharge base (m + 1)) + base * 2 := by
            rw [Nat.add_assoc, Nat.add_assoc, Nat.add_comm (base * 2) (surcharge base (m + 1)),
                ← Nat.add_assoc, ← Nat.add_assoc, Nat.add_assoc (surcharge base (m + 2))]
      _   = surcharge base (m + 2) + (surcharge base (m + 1) + base * (2 * m + 1)) + 2 * base := by
            rw [Nat.add_comm (base * (2 * m + 1)) (surcharge base (m + 1)), Nat.mul_comm base 2]
      _   = surcharge base (m + 2) + surcharge base (m + 2) + 2 * base := by
            rw [← hstep1]
      _   = 2 * surcharge base (m + 2) + 2 * base := by
            rw [← Nat.two_mul]

/--
Corollary: Strict midpoint convexity (`Δ² > 0`) whenever `base > 0` and `k >= 1`.
-/
theorem discrete_second_difference_strictly_positive (base k : Nat)
    (hbase : base > 0) (hk : k >= 1) :
    surcharge base (k + 2) + surcharge base k > 2 * surcharge base (k + 1) := by
  rw [discrete_second_difference_constant_convex base k hk]
  exact Nat.lt_add_of_pos_right (Nat.mul_pos (Nat.succ_pos 1) hbase)

/--
Polynomial step identity used in the closed-form sum of squares:
`m * (2 * m + 1) + 6 * (m + 1) = (m + 2) * (2 * m + 3)`.
-/
private theorem sum_sq_poly_step (m : Nat) :
    m * (2 * m + 1) + 6 * (m + 1) = (m + 2) * (2 * m + 3) := by
  calc
    m * (2 * m + 1) + 6 * (m + 1)
        = (m * (2 * m) + m * 1) + (6 * m + 6 * 1) := by
          rw [Nat.mul_add, Nat.mul_add]
    _   = m * (2 * m) + (m + 6 * m) + 6 := by
          rw [Nat.mul_one, Nat.mul_one, Nat.add_assoc, ← Nat.add_assoc m (6 * m) 6, ← Nat.add_assoc]
    _   = m * (2 * m) + 7 * m + 6 := by
          have h7 : m + 6 * m = 7 * m := by
            calc
              m + 6 * m = 1 * m + 6 * m := by rw [Nat.one_mul]
              _ = (1 + 6) * m := by rw [← Nat.add_mul]
              _ = 7 * m := rfl
          rw [h7]
    _   = m * (2 * m) + (3 * m + 4 * m) + 6 := by
          have h34 : 7 * m = 3 * m + 4 * m := by
            calc
              7 * m = (3 + 4) * m := rfl
              _ = 3 * m + 4 * m := by rw [Nat.add_mul]
          rw [h34]
    _   = (m * (2 * m) + m * 3) + (2 * (2 * m) + 2 * 3) := by
          have h22 : 4 * m = 2 * (2 * m) := by
            rw [← Nat.mul_assoc]
          rw [Nat.mul_comm 3 m, h22, ← Nat.add_assoc (m * (2 * m)) (m * 3) (2 * (2 * m)),
              Nat.add_assoc (m * (2 * m) + m * 3) (2 * (2 * m)) 6]
    _   = m * (2 * m + 3) + 2 * (2 * m + 3) := by
          rw [← Nat.mul_add, ← Nat.mul_add]
    _   = (m + 2) * (2 * m + 3) := by
          rw [← Nat.add_mul]

/--
Inductive closed form for `6 * sumSurcharge base (m + 1)`.
-/
theorem sumSurcharge_closed_form_succ (base : Nat) :
    ∀ m : Nat, 6 * sumSurcharge base (m + 1) = base * m * (m + 1) * (2 * m + 1)
  | 0 => by
    change 6 * (0 + surcharge base 1) = base * 0 * 1 * 1
    rw [(casual_human_zero_surcharge base).2, Nat.add_zero, Nat.mul_zero, Nat.mul_zero]
  | m + 1 => by
    have ih := sumSurcharge_closed_form_succ base m
    have h2 : 2 * (m + 1) + 1 = 2 * m + 3 := by
      rw [Nat.mul_add, Nat.mul_one, Nat.add_assoc]
    calc
      6 * sumSurcharge base (m + 2)
          = 6 * (sumSurcharge base (m + 1) + surcharge base (m + 2)) := rfl
      _   = 6 * sumSurcharge base (m + 1) + 6 * surcharge base (m + 2) := by
            rw [Nat.mul_add]
      _   = base * m * (m + 1) * (2 * m + 1) + 6 * (base * (m + 1) * (m + 1)) := by
            rw [ih, surcharge_succ base (m + 1)]
      _   = base * (m + 1) * (m * (2 * m + 1)) + base * (m + 1) * (6 * (m + 1)) := by
            have hl : base * m * (m + 1) * (2 * m + 1) = base * (m + 1) * (m * (2 * m + 1)) := by
              calc
                base * m * (m + 1) * (2 * m + 1)
                    = (base * (m * (m + 1))) * (2 * m + 1) := by rw [Nat.mul_assoc base m (m + 1)]
                _   = (base * ((m + 1) * m)) * (2 * m + 1) := by rw [Nat.mul_comm m (m + 1)]
                _   = ((base * (m + 1)) * m) * (2 * m + 1) := by rw [← Nat.mul_assoc]
                _   = base * (m + 1) * (m * (2 * m + 1)) := by rw [Nat.mul_assoc]
            have hr : 6 * (base * (m + 1) * (m + 1)) = base * (m + 1) * (6 * (m + 1)) := by
              calc
                6 * (base * (m + 1) * (m + 1))
                    = (6 * (base * (m + 1))) * (m + 1) := by rw [← Nat.mul_assoc]
                _   = ((base * (m + 1)) * 6) * (m + 1) := by rw [Nat.mul_comm 6 (base * (m + 1))]
                _   = base * (m + 1) * (6 * (m + 1)) := by rw [Nat.mul_assoc]
            rw [hl, hr]
      _   = base * (m + 1) * (m * (2 * m + 1) + 6 * (m + 1)) := by
            rw [← Nat.mul_add]
      _   = base * (m + 1) * ((m + 2) * (2 * m + 3)) := by
            rw [sum_sq_poly_step m]
      _   = base * (m + 1) * (m + 2) * (2 * (m + 1) + 1) := by
            rw [← Nat.mul_assoc, ← h2]

/--
Headline Theorem 4: Exact closed-form cumulative burst cost for `n >= 1`:
`6 * sumSurcharge base n = base * (n - 1) * n * (2 * n - 1)`.
This establishes an exact cubic (`Θ(base * n^3)`) cumulative spam barrier.
-/
theorem cumulative_burst_cubic_lower_bound (base n : Nat) (hn : n >= 1) :
    6 * sumSurcharge base n = base * (n - 1) * n * (2 * n - 1) := by
  cases n with
  | zero =>
    exact False.elim (Nat.not_succ_le_zero 0 hn)
  | succ m =>
    have hsub1 : m + 1 - 1 = m := Nat.add_sub_cancel m 1
    have hsub2 : 2 * (m + 1) - 1 = 2 * m + 1 := by
      calc
        2 * (m + 1) - 1 = (2 * m + 1) + 1 - 1 := by
          rw [Nat.mul_add, Nat.mul_one, Nat.add_assoc]
        _ = 2 * m + 1 := Nat.add_sub_cancel (2 * m + 1) 1
    rw [hsub1, hsub2]
    exact sumSurcharge_closed_form_succ base m

/--
Explicit cubic lower bound corollary:
for all `n >= 1`, `3 * sumSurcharge base n >= base * (n - 1) ^ 3`.
-/
theorem cumulative_burst_cubic_inequality (base n : Nat) (hn : n >= 1) :
    3 * sumSurcharge base n >= base * (n - 1) * (n - 1) * (n - 1) := by
  cases n with
  | zero =>
    exact False.elim (Nat.not_succ_le_zero 0 hn)
  | succ m =>
    have hclosed : 6 * sumSurcharge base (m + 1) = base * m * (m + 1) * (2 * m + 1) :=
      sumSurcharge_closed_form_succ base m
    have hsub : m + 1 - 1 = m := Nat.add_sub_cancel m 1
    rw [hsub]
    have h1 : base * m * m <= base * m * (m + 1) :=
      Nat.mul_le_mul_left (base * m) (Nat.le_succ m)
    have h2 : base * m * m * (2 * m) <= base * m * (m + 1) * (2 * m + 1) :=
      Nat.mul_le_mul h1 (Nat.le_succ (2 * m))
    have h3 : 2 * (base * m * m * m) <= 2 * (3 * sumSurcharge base (m + 1)) := by
      calc
        2 * (base * m * m * m)
            = base * m * m * (2 * m) := by
              rw [Nat.mul_comm 2 (base * m * m * m), Nat.mul_assoc (base * m * m) m 2,
                  Nat.mul_comm m 2]
        _   <= base * m * (m + 1) * (2 * m + 1) := h2
        _   = 6 * sumSurcharge base (m + 1) := hclosed.symm
        _   = 2 * (3 * sumSurcharge base (m + 1)) := by rw [← Nat.mul_assoc]
    exact Nat.le_of_mul_le_mul_left h3 (Nat.succ_pos 1)

/--
Global non-decreasing monotonicity of `surcharge` in call index `k` (including `0 -> 1`).
-/
theorem surcharge_monotone_in_k (base k1 k2 : Nat) (hle : k1 <= k2) :
    surcharge base k1 <= surcharge base k2 := by
  rw [surcharge_eq_sq, surcharge_eq_sq]
  have hsub : k1 - 1 <= k2 - 1 := Nat.sub_le_sub_right hle 1
  exact Nat.mul_le_mul (Nat.mul_le_mul_left base hsub) hsub

/--
Capped quadratic surcharge preserves `0` cost for casual human callers (`k = 0` and `k = 1`).
-/
theorem capped_surcharge_human_zero (base cap : Nat) :
    cappedSurcharge base cap 0 = 0 ∧ cappedSurcharge base cap 1 = 0 := by
  unfold cappedSurcharge
  rw [(casual_human_zero_surcharge base).1, (casual_human_zero_surcharge base).2]
  exact ⟨Nat.min_zero cap, Nat.min_zero cap⟩


/-! ## Section 2: `token-wrap #694` Exact Integer Floor Share Accounting -/

/--
Exact integer floor share value (`token-wrap #694`):
given escrow balance `E` and circulating supply `S`, each share's exact integer
floor backing is `E / S`.
-/
def shareFloor (E S : Nat) : Nat :=
  E / S

/--
Headline Theorem 5: Burning `b` shares while keeping positive remaining supply
(`0 < S - b`, `b <= S`) monotonically preserves or raises the exact integer
floor share value: `shareFloor E (S - b) >= shareFloor E S`.
-/
theorem token_wrap_burn_monotonic_floor (E S b : Nat) (hpos : 0 < S - b) (_hb : b <= S) :
    shareFloor E (S - b) >= shareFloor E S := by
  unfold shareFloor
  have hle : S - b <= S := Nat.sub_le S b
  have hmul : (E / S) * (S - b) <= (E / S) * S := Nat.mul_le_mul_left (E / S) hle
  have hdiv : (E / S) * S <= E := Nat.div_mul_le_self E S
  exact (Nat.le_div_iff_mul_le hpos).mpr (Nat.le_trans hmul hdiv)

/--
Headline Theorem 6: Adding any non-negative transfer fee `f : Nat` into escrow
(`E' = E + f`) monotonically preserves or raises the exact integer floor share
value: `shareFloor (E + f) S >= shareFloor E S`.
-/
theorem token_wrap_fee_inflow_monotonic (E S f : Nat) :
    shareFloor (E + f) S >= shareFloor E S :=
  Nat.div_le_div_right (Nat.le_add_right E f)

/--
Headline Theorem 7: Simultaneously adding escrow fee inflow `f` and burning `b`
shares (`0 < S - b`, `b <= S`) preserves monotonicity:
`shareFloor (E + f) (S - b) >= shareFloor E S`.
-/
theorem token_wrap_combined_burn_and_fee (E S b f : Nat) (hpos : 0 < S - b) (hb : b <= S) :
    shareFloor (E + f) (S - b) >= shareFloor E S :=
  Nat.le_trans
    (token_wrap_fee_inflow_monotonic E S f)
    (token_wrap_burn_monotonic_floor (E + f) S b hpos hb)

/--
Conservation Corollary A: Even when burning `b` shares withdraws the exact
integer floor payout `b * shareFloor E S` from escrow, the remaining shares
retain at least the previous integer floor value.
-/
theorem token_wrap_floor_redeem_preserves_floor (E S b : Nat) (hpos : 0 < S - b) (hb : b <= S) :
    shareFloor (E - b * shareFloor E S) (S - b) >= shareFloor E S := by
  unfold shareFloor
  have hsum : (E / S) * (S - b) + b * (E / S) <= E := by
    calc
      (E / S) * (S - b) + b * (E / S)
          = (E / S) * (S - b) + (E / S) * b := by rw [Nat.mul_comm b (E / S)]
      _   = (E / S) * ((S - b) + b) := by rw [← Nat.mul_add]
      _   = (E / S) * S := by rw [Nat.sub_add_cancel hb]
      _   <= E := Nat.div_mul_le_self E S
  have hle : (E / S) * (S - b) <= E - b * (E / S) := Nat.le_sub_of_add_le hsum
  exact (Nat.le_div_iff_mul_le hpos).mpr hle

/--
Conservation Corollary B: Even under exact pro-rata floor redemption
`payout = (b * E) / S` (which is `>= b * (E / S)` due to remainder rounding),
the remaining shares still preserve `shareFloor (E - (b * E) / S) (S - b) >= shareFloor E S`.
-/
theorem token_wrap_pro_rata_redeem_preserves_floor (E S b : Nat) (hpos : 0 < S - b) (hb : b <= S) :
    shareFloor (E - (b * E) / S) (S - b) >= shareFloor E S := by
  unfold shareFloor
  have hS : 0 < S := Nat.lt_of_lt_of_le hpos (Nat.sub_le S b)
  have hdecomp : E = (E / S) * S + E % S := by
    rw [Nat.mul_comm (E / S) S]
    exact (Nat.div_add_mod E S).symm
  have hpayout : (b * E) / S = b * (E / S) + (b * (E % S)) / S := by
    calc
      (b * E) / S
          = (b * ((E / S) * S + E % S)) / S := by conv => lhs; rw [hdecomp]
      _   = (b * (E / S) * S + b * (E % S)) / S := by
            rw [Nat.mul_add, Nat.mul_assoc]
      _   = (b * (E % S) + b * (E / S) * S) / S := by
            rw [Nat.add_comm]
      _   = (b * (E % S)) / S + b * (E / S) := Nat.add_mul_div_right (b * (E % S)) (b * (E / S)) hS
      _   = b * (E / S) + (b * (E % S)) / S := Nat.add_comm _ _
  have hrem : (b * (E % S)) / S <= E % S := by
    have hmul : b * (E % S) <= S * (E % S) := Nat.mul_le_mul_right (E % S) hb
    have hdiv : (b * (E % S)) / S <= (S * (E % S)) / S := Nat.div_le_div_right hmul
    rw [Nat.mul_div_right (E % S) hS] at hdiv
    exact hdiv
  have hsum : (E / S) * (S - b) + (b * E) / S <= E := by
    calc
      (E / S) * (S - b) + (b * E) / S
          = (E / S) * (S - b) + (b * (E / S) + (b * (E % S)) / S) := by rw [hpayout]
      _   = ((E / S) * (S - b) + (E / S) * b) + (b * (E % S)) / S := by
            rw [← Nat.add_assoc, Nat.mul_comm b (E / S)]
      _   = (E / S) * ((S - b) + b) + (b * (E % S)) / S := by rw [← Nat.mul_add]
      _   = (E / S) * S + (b * (E % S)) / S := by rw [Nat.sub_add_cancel hb]
      _   <= (E / S) * S + E % S := Nat.add_le_add_left hrem ((E / S) * S)
      _   = E := hdecomp.symm
  have hle : (E / S) * (S - b) <= E - (b * E) / S := Nat.le_sub_of_add_le hsum
  exact (Nat.le_div_iff_mul_le hpos).mpr hle

/--
Conservation Corollary C: Whenever fee inflow `f` covers at least one unit per
remaining share (`f >= S - b`, `0 < S - b`, `b <= S`), the integer share floor
increases strictly by at least `1`.
-/
theorem token_wrap_strict_fee_step (E S b f : Nat)
    (hpos : 0 < S - b) (hb : b <= S) (hf : f >= S - b) :
    shareFloor (E + f) (S - b) > shareFloor E S := by
  have hburn : shareFloor E S <= shareFloor E (S - b) :=
    token_wrap_burn_monotonic_floor E S b hpos hb
  have hstep : shareFloor E (S - b) + 1 <= shareFloor (E + f) (S - b) := by
    unfold shareFloor
    have hadd : E + (S - b) <= E + f := Nat.add_le_add_left hf E
    have hdiv : (E + (S - b)) / (S - b) <= (E + f) / (S - b) := Nat.div_le_div_right hadd
    rw [Nat.add_div_right E hpos] at hdiv
    exact hdiv
  exact Nat.lt_of_le_of_lt hburn (Nat.lt_of_lt_of_le (Nat.lt_succ_self _) hstep)


/-! ## Section 3: Kernel Axiom Audits (`#print axioms`) -/

#print axioms casual_human_zero_surcharge
#print axioms burst_strictly_increasing
#print axioms discrete_second_difference_constant_convex
#print axioms cumulative_burst_cubic_lower_bound
#print axioms token_wrap_burn_monotonic_floor
#print axioms token_wrap_fee_inflow_monotonic
#print axioms token_wrap_combined_burn_and_fee
#print axioms discrete_second_difference_strictly_positive
#print axioms cumulative_burst_cubic_inequality
#print axioms surcharge_monotone_in_k
#print axioms capped_surcharge_human_zero
#print axioms token_wrap_floor_redeem_preserves_floor
#print axioms token_wrap_pro_rata_redeem_preserves_floor
#print axioms token_wrap_strict_fee_step
