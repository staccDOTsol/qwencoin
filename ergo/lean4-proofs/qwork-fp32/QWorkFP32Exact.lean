/-
  QWorkFP32Exact.lean
  ===================
  Machine-checked Lean 4 formal proof of IEEE-754 binary32 (FP32) bit-exactness
  for QWork/1 INT16 MLP evaluation, consensus sign-boundary preservation,
  BF16/FP16 exactness impossibility, order-independent SIMD reduction exactness,
  and inductive 24-layer / 24-block gated-MLP exactness.

  Pure Lean 4 core stdlib (zero external packages, zero Mathlib).
  Every theorem is kernel-checked with no gaps, no custom postulates, and no
  unverified compiler-trust shortcuts.
-/

/-! ## 1. Canonical QWork/1 and IEEE-754 Format Constants -/

/-- Measured worst-case row L1 norm across all 72 QWork/1 INT16 matrices (`down` at L2 r0). -/
def maxRowL1 : Nat := 302002

/-- IEEE-754 binary32 (FP32) significand precision (1 implicit + 23 explicit bits). -/
def fp32Precision : Nat := 24

/-- IEEE-754 binary16 (FP16) significand precision (1 implicit + 10 explicit bits). -/
def fp16Precision : Nat := 11

/-- BFloat16 (BF16) significand precision (1 implicit + 7 explicit bits). -/
def bf16Precision : Nat := 8

/-- Maximum consecutive exact integer magnitude `2^24 = 16,777,216` in IEEE-754 binary32. -/
def fp32ExactMax : Nat := 2 ^ fp32Precision

/-- Maximum consecutive exact integer magnitude `2^11 = 2,048` in IEEE-754 binary16 (FP16). -/
def fp16ExactMax : Nat := 2 ^ fp16Precision

/-- Maximum consecutive exact integer magnitude `2^8 = 256` in BFloat16 (BF16). -/
def bf16ExactMax : Nat := 2 ^ bf16Precision

/-- Canonical QWork/1 MLP depth (24 gated-MLP blocks, 72 INT16 weight matrices). -/
def qworkNumLayers : Nat := 24

/-- Signed 32-bit integer maximum `2^31 - 1 = 2,147,483,647`. -/
def int32Max : Nat := 2 ^ 31 - 1

/-- Explicit odd witness dot product `302,001 <= 302,002` that breaks BF16 and FP16 exactness. -/
def witnessOddDot : Nat := 302001

/-! ## 2. Exact Binary Floating-Point Integer Representability -/

/-- An integer `z` is exactly representable in a binary floating-point format with
    `p` significand bits (within exponent range) iff its magnitude factors as
    `|z| = m * 2^e` with `m < 2^p`. -/
def IsBinFloatExact (p : Nat) (z : Int) : Prop :=
  ∃ m e : Nat, m < 2 ^ p ∧ z.natAbs = m * 2 ^ e

/-- Every integer with magnitude strictly below `2^p` is exactly representable
    in a `p`-bit-significand binary floating-point format (with exponent `e = 0`). -/
theorem natAbs_lt_pow_isBinFloatExact (p : Nat) (z : Int) (h : z.natAbs < 2 ^ p) :
    IsBinFloatExact p z :=
  ⟨z.natAbs, 0, h, by simp⟩

/-- No odd integer `k >= 2^p` is exactly representable in a `p`-bit-significand
    binary floating-point format (`e = 0` violates `m < 2^p`; `e >= 1` forces `k` even). -/
theorem odd_ge_pow_not_binfloat_exact
    (p k : Nat)
    (hodd : k % 2 = 1)
    (hge : 2 ^ p ≤ k) :
    ¬ IsBinFloatExact p (k : Int) := by
  intro ⟨m, e, hm, heq⟩
  have hk : k = m * 2 ^ e := by
    simpa [Int.natAbs_natCast] using heq
  cases e with
  | zero =>
    simp at hk
    omega
  | succ e' =>
    have hmod : k % 2 = 0 := by
      rw [hk, Nat.pow_succ, ← Nat.mul_assoc]
      exact Nat.mul_mod_left (m * 2 ^ e') 2
    omega

/-- An abstract IEEE-754 binary32 integer rounding operator preserves every integer
    that is exactly representable with a 24-bit significand (holds for all IEEE-754
    rounding modes: RNE, RTZ, RTP, RTN, RNA). -/
def IsExactOnFP32 (roundFP32 : Int → Int) : Prop :=
  ∀ z : Int, IsBinFloatExact fp32Precision z → roundFP32 z = z

/-! ## 3. Headline Theorem 1: FP32 Exact Headroom Bound (`>= 55x`) -/

/-- Headline Theorem 1: `maxRowL1 = 302,002` sits strictly below IEEE-754 binary32's
    exact integer ceiling `2^24 = 16,777,216`, with more than `55x` headroom
    (`55 * 302,002 = 16,610,110 < 16,777,216`). -/
theorem qwork_fp32_exact_bound :
    maxRowL1 < fp32ExactMax ∧ 55 * maxRowL1 < fp32ExactMax := by
  unfold maxRowL1 fp32ExactMax fp32Precision
  decide

/-- Companion bound for canonical `int32` evaluation: `>= 7,110x` headroom below `2^31 - 1`. -/
theorem qwork_int32_exact_bound :
    maxRowL1 < int32Max ∧ 7110 * maxRowL1 < int32Max := by
  unfold maxRowL1 int32Max
  decide

/-! ## 4. Exact Integer Dot Product, L1 Norm, and Headline Theorem 2 -/

/-- Exact integer dot product of two vectors (truncated to the shorter list). -/
def dot : List Int → List Int → Int
  | [], _ => 0
  | _, [] => 0
  | wi :: ws, xi :: xs => wi * xi + dot ws xs

/-- Exact L1 norm (sum of integer magnitudes) of a weight row. -/
def l1Norm : List Int → Nat
  | [] => 0
  | wi :: ws => wi.natAbs + l1Norm ws

/-- Predicate asserting every activation coordinate lies in `{-1, +1}`. -/
def IsBinaryVec (x : List Int) : Prop :=
  ∀ b ∈ x, b = 1 ∨ b = -1

/-- Multiplying any integer `w` by a binary activation `b ∈ {1, -1}` preserves magnitude. -/
theorem natAbs_mul_binary (w b : Int) (hb : b = 1 ∨ b = -1) :
    (w * b).natAbs = w.natAbs := by
  rcases hb with rfl | rfl
  · simp
  · simp

/-- Fundamental L1-bound lemma: for ANY weight row `w` and ANY binary vector `x`
    with entries in `{-1, +1}`, `|dot w x| <= l1Norm w`. -/
theorem dot_natAbs_le_l1Norm (w x : List Int) (hx : ∀ b ∈ x, b = 1 ∨ b = -1) :
    Int.natAbs (dot w x) ≤ l1Norm w := by
  induction w generalizing x with
  | nil =>
    simp [dot, l1Norm]
  | cons wi ws ih =>
    cases x with
    | nil =>
      simp [dot, l1Norm]
    | cons xi xs =>
      have hxi : xi = 1 ∨ xi = -1 := hx xi (List.Mem.head xs)
      have hxs : ∀ b ∈ xs, b = 1 ∨ b = -1 := fun b hb => hx b (List.Mem.tail xi hb)
      have hrest : Int.natAbs (dot ws xs) ≤ l1Norm ws := ih xs hxs
      have htri : Int.natAbs (wi * xi + dot ws xs) ≤ Int.natAbs (wi * xi) + Int.natAbs (dot ws xs) :=
        Int.natAbs_add_le (wi * xi) (dot ws xs)
      have hmul : Int.natAbs (wi * xi) = wi.natAbs := natAbs_mul_binary wi xi hxi
      simp only [dot, l1Norm]
      omega

/-- Headline Theorem 2: For any weight row `w` with `l1Norm w <= 302,002` and any binary
    input vector `x ∈ {-1, +1}^*`, `|dot w x| <= l1Norm w < 2^24`, guaranteeing exact
    representability in IEEE-754 binary32 with zero rounding error. -/
theorem int_sum_within_fp32_exact
    (w x : List Int)
    (hx : ∀ b ∈ x, b = 1 ∨ b = -1)
    (hl1 : l1Norm w ≤ maxRowL1) :
    Int.natAbs (dot w x) ≤ l1Norm w ∧
      Int.natAbs (dot w x) < fp32ExactMax ∧
      IsBinFloatExact fp32Precision (dot w x) := by
  have hle : Int.natAbs (dot w x) ≤ l1Norm w := dot_natAbs_le_l1Norm w x hx
  have hbound : maxRowL1 < fp32ExactMax := qwork_fp32_exact_bound.1
  have hlt : Int.natAbs (dot w x) < fp32ExactMax := Nat.lt_of_le_of_lt (Nat.le_trans hle hl1) hbound
  exact ⟨hle, hlt, natAbs_lt_pow_isBinFloatExact fp32Precision (dot w x) hlt⟩

/-- Prefix monotonicity of L1 norm: any prefix of a weight row has L1 norm <= the full row. -/
theorem l1Norm_take_le (k : Nat) (w : List Int) :
    l1Norm (w.take k) ≤ l1Norm w := by
  induction w generalizing k with
  | nil =>
    simp [l1Norm]
  | cons wi ws ih =>
    cases k with
    | zero =>
      simp [l1Norm]
    | succ k' =>
      simp only [List.take_succ_cons, l1Norm]
      have hsub := ih k'
      omega

/-- Every prefix partial sum of a QWork/1 dot product stays strictly within IEEE-754 binary32's
    exact integer range `(-2^24, 2^24)`. -/
theorem partial_sums_within_fp32_exact
    (k : Nat) (w x : List Int)
    (hx : ∀ b ∈ x, b = 1 ∨ b = -1)
    (hl1 : l1Norm w ≤ maxRowL1) :
    Int.natAbs (dot (w.take k) (x.take k)) ≤ l1Norm w ∧
      Int.natAbs (dot (w.take k) (x.take k)) < fp32ExactMax ∧
      IsBinFloatExact fp32Precision (dot (w.take k) (x.take k)) := by
  have hxk : ∀ b ∈ x.take k, b = 1 ∨ b = -1 := fun b hb => hx b (List.mem_of_mem_take hb)
  have hl1k : l1Norm (w.take k) ≤ l1Norm w := l1Norm_take_le k w
  have hmain := int_sum_within_fp32_exact (w.take k) (x.take k) hxk (Nat.le_trans hl1k hl1)
  exact ⟨Nat.le_trans hmain.1 hl1k, hmain.2.1, hmain.2.2⟩

/-! ## 5. Step-by-Step FP32 Accumulation & Order-Independent Tree Reduction -/

/-- Sequential IEEE-754 FP32 multiply-accumulate loop where every product and every
    running sum is rounded by `roundFP32`. -/
def dotFP32Acc (roundFP32 : Int → Int) (acc : Int) : List Int → List Int → Int
  | [], _ => acc
  | _, [] => acc
  | wi :: ws, xi :: xs =>
      let prod := roundFP32 (wi * xi)
      let next := roundFP32 (acc + prod)
      dotFP32Acc roundFP32 next ws xs

/-- Top-level sequential IEEE-754 FP32 dot product starting from accumulator `0`. -/
def dotFP32 (roundFP32 : Int → Int) (w x : List Int) : Int :=
  dotFP32Acc roundFP32 0 w x

/-- Inductive accumulator invariant: when `|acc| + l1Norm w <= maxRowL1`, every intermediate
    product and every intermediate sum is exact in FP32, so rounded MAC equals `acc + dot w x`. -/
theorem dotFP32Acc_eq_add_dot
    (roundFP32 : Int → Int)
    (hfp : IsExactOnFP32 roundFP32)
    (acc : Int) (w x : List Int)
    (hx : ∀ b ∈ x, b = 1 ∨ b = -1)
    (hbound : acc.natAbs + l1Norm w ≤ maxRowL1) :
    dotFP32Acc roundFP32 acc w x = acc + dot w x := by
  induction w generalizing acc x with
  | nil =>
    simp [dotFP32Acc, dot]
  | cons wi ws ih =>
    cases x with
    | nil =>
      simp [dotFP32Acc, dot]
    | cons xi xs =>
      have hxi : xi = 1 ∨ xi = -1 := hx xi (List.Mem.head xs)
      have hxs : ∀ b ∈ xs, b = 1 ∨ b = -1 := fun b hb => hx b (List.Mem.tail xi hb)
      have hmul : (wi * xi).natAbs = wi.natAbs := natAbs_mul_binary wi xi hxi
      have hfpMax : maxRowL1 < fp32ExactMax := qwork_fp32_exact_bound.1
      have hprodLt : (wi * xi).natAbs < fp32ExactMax := by
        simp only [l1Norm] at hbound
        omega
      have hprodExact : roundFP32 (wi * xi) = wi * xi :=
        hfp (wi * xi) (natAbs_lt_pow_isBinFloatExact fp32Precision (wi * xi) hprodLt)
      have hnextAbs : (acc + wi * xi).natAbs ≤ acc.natAbs + wi.natAbs := by
        have htri := Int.natAbs_add_le acc (wi * xi)
        omega
      have hnextLt : (acc + wi * xi).natAbs < fp32ExactMax := by
        simp only [l1Norm] at hbound
        omega
      have hnextExact : roundFP32 (acc + wi * xi) = acc + wi * xi :=
        hfp (acc + wi * xi) (natAbs_lt_pow_isBinFloatExact fp32Precision (acc + wi * xi) hnextLt)
      have hrecBound : (acc + wi * xi).natAbs + l1Norm ws ≤ maxRowL1 := by
        simp only [l1Norm] at hbound
        omega
      simp only [dotFP32Acc, hprodExact, hnextExact, dot]
      rw [ih (acc + wi * xi) xs hxs hrecBound]
      omega

/-- Sequential rounded FP32 dot product equals the exact integer dot product whenever
    `l1Norm w <= 302,002` and `x ∈ {-1, +1}^*`. -/
theorem dotFP32_eq_dot
    (roundFP32 : Int → Int)
    (hfp : IsExactOnFP32 roundFP32)
    (w x : List Int)
    (hx : ∀ b ∈ x, b = 1 ∨ b = -1)
    (hl1 : l1Norm w ≤ maxRowL1) :
    dotFP32 roundFP32 w x = dot w x := by
  have h := dotFP32Acc_eq_add_dot roundFP32 hfp 0 w x hx (by simpa using hl1)
  simpa [dotFP32] using h

/-- Arbitrary binary reduction tree modeling SIMD lane splits, pairwise BLAS SGEMV,
    or GPU warp-tree reductions in any parenthesization order. -/
inductive ReduceTree where
  | leaf (w x : Int) : ReduceTree
  | node (left right : ReduceTree) : ReduceTree

/-- Every leaf activation in the reduction tree lies in `{-1, +1}`. -/
def ReduceTree.allBinary : ReduceTree → Prop
  | .leaf _ x => x = 1 ∨ x = -1
  | .node l r => l.allBinary ∧ r.allBinary

/-- Total L1 weight norm across all leaves of the reduction tree. -/
def ReduceTree.l1Sum : ReduceTree → Nat
  | .leaf w _ => w.natAbs
  | .node l r => l.l1Sum + r.l1Sum

/-- Exact integer evaluation of a reduction tree. -/
def ReduceTree.evalExact : ReduceTree → Int
  | .leaf w x => w * x
  | .node l r => l.evalExact + r.evalExact

/-- IEEE-754 FP32 rounded evaluation of a reduction tree (rounding every leaf product
    and every internal node sum). -/
def ReduceTree.evalFP32 (roundFP32 : Int → Int) : ReduceTree → Int
  | .leaf w x => roundFP32 (w * x)
  | .node l r => roundFP32 (l.evalFP32 roundFP32 + r.evalFP32 roundFP32)

/-- Every subtree sum is bounded in magnitude by its leaf L1 norm. -/
theorem ReduceTree.natAbs_evalExact_le_l1Sum (t : ReduceTree) (hb : t.allBinary) :
    t.evalExact.natAbs ≤ t.l1Sum := by
  induction t with
  | leaf w x =>
    simp only [ReduceTree.evalExact, ReduceTree.l1Sum]
    rw [natAbs_mul_binary w x hb]
    exact Nat.le_refl _
  | node l r ihl ihr =>
    have hl := ihl hb.1
    have hr := ihr hb.2
    have htri := Int.natAbs_add_le l.evalExact r.evalExact
    simp only [ReduceTree.evalExact, ReduceTree.l1Sum]
    omega

/-- Order-independent exactness: ANY parenthesization / SIMD / warp reduction tree
    with total L1 norm `<= 302,002` evaluates identically in FP32 and exact integer math. -/
theorem ReduceTree.evalFP32_eq_evalExact
    (roundFP32 : Int → Int)
    (hfp : IsExactOnFP32 roundFP32)
    (t : ReduceTree)
    (hb : t.allBinary)
    (hl1 : t.l1Sum ≤ maxRowL1) :
    t.evalFP32 roundFP32 = t.evalExact := by
  induction t with
  | leaf w x =>
    have hmul : (w * x).natAbs = w.natAbs := natAbs_mul_binary w x hb
    have hfpMax : maxRowL1 < fp32ExactMax := qwork_fp32_exact_bound.1
    have hlt : (w * x).natAbs < fp32ExactMax := by
      simp only [ReduceTree.l1Sum] at hl1
      omega
    exact hfp (w * x) (natAbs_lt_pow_isBinFloatExact fp32Precision (w * x) hlt)
  | node l r ihl ihr =>
    have hlBound : l.l1Sum ≤ maxRowL1 := by
      simp only [ReduceTree.l1Sum] at hl1
      omega
    have hrBound : r.l1Sum ≤ maxRowL1 := by
      simp only [ReduceTree.l1Sum] at hl1
      omega
    have hlEq := ihl hb.1 hlBound
    have hrEq := ihr hb.2 hrBound
    have hlAbs := ReduceTree.natAbs_evalExact_le_l1Sum l hb.1
    have hrAbs := ReduceTree.natAbs_evalExact_le_l1Sum r hb.2
    have htri := Int.natAbs_add_le l.evalExact r.evalExact
    have hfpMax : maxRowL1 < fp32ExactMax := qwork_fp32_exact_bound.1
    have hsumLt : (l.evalExact + r.evalExact).natAbs < fp32ExactMax := by
      simp only [ReduceTree.l1Sum] at hl1
      omega
    simp only [ReduceTree.evalFP32, ReduceTree.evalExact, hlEq, hrEq]
    exact hfp (l.evalExact + r.evalExact)
      (natAbs_lt_pow_isBinFloatExact fp32Precision (l.evalExact + r.evalExact) hsumLt)

/-! ## 6. Headline Theorem 3: Consensus Sign Preservation & Zero-Boundary Proof -/

/-- Canonical QWork/1 consensus sign function (`exec/qwork.c:116-118`):
    strictly positive maps to `+1`; exact `0` and all negative integers map to `-1`. -/
def qworkSign (v : Int) : Int :=
  if v > 0 then 1 else -1

/-- Non-canonical `>= 0` sign bug that maps `0` to `+1` instead of `-1`. -/
def buggyGeZeroSign (v : Int) : Int :=
  if v ≥ 0 then 1 else -1

/-- `qworkSign` always produces a binary activation in `{-1, +1}`. -/
theorem qworkSign_is_binary (v : Int) : qworkSign v = 1 ∨ qworkSign v = -1 := by
  unfold qworkSign
  split
  · exact Or.inl rfl
  · exact Or.inr rfl

/-- Headline Theorem 3: Exact FP32 evaluation (`eval_fp32 = exact_int`) strictly preserves
    QWork/1's consensus sign function `qworkSign`, AND `qworkSign 0 = -1` (formally
    catching the `>= 0` consensus divergence bug at `v = 0`). -/
theorem fp32_preserves_qwork_sign
    (eval_fp32 exact_int : Int)
    (h_exact : eval_fp32 = exact_int) :
    qworkSign eval_fp32 = qworkSign exact_int ∧
      qworkSign 0 = -1 ∧
      qworkSign 0 ≠ buggyGeZeroSign 0 := by
  subst h_exact
  exact ⟨rfl, rfl, by decide⟩

/-- Even a `+1` rounding error at exact dot product `0` flips the consensus sign
    (`qworkSign 0 = -1` vs `qworkSign 1 = 1`), explaining why nonzero rounding error
    breaks QWork/1 PoW consensus. -/
theorem unit_rounding_error_flips_zero_sign :
    qworkSign (0 + 1) ≠ qworkSign 0 := by
  decide

/-- End-to-end row activation corollary: rounded FP32 dot product followed by `qworkSign`
    matches exact integer dot product followed by `qworkSign` bit-for-bit. -/
theorem fp32_acc_preserves_qwork_sign
    (roundFP32 : Int → Int)
    (hfp : IsExactOnFP32 roundFP32)
    (w x : List Int)
    (hx : ∀ b ∈ x, b = 1 ∨ b = -1)
    (hl1 : l1Norm w ≤ maxRowL1) :
    qworkSign (dotFP32 roundFP32 w x) = qworkSign (dot w x) :=
  (fp32_preserves_qwork_sign (dotFP32 roundFP32 w x) (dot w x)
    (dotFP32_eq_dot roundFP32 hfp w x hx hl1)).1

/-! ## 7. Headline Theorem 4: BF16 & FP16 Exactness Impossibility -/

/-- Headline Theorem 4: Both BFloat16 (`2^8 = 256`) and IEEE-754 FP16 (`2^11 = 2,048`)
    fall strictly below `maxRowL1 = 302,002`, and the explicit odd integer `k = 302,001 <= 302,002`
    is not divisible by `2`, exceeds `2^11`, and is formally unrepresentable in BOTH BF16
    and FP16 (while remaining exact in FP32). -/
theorem bf16_fp16_insufficient :
    bf16ExactMax < maxRowL1 ∧
    fp16ExactMax < maxRowL1 ∧
    ∃ k : Nat,
      k = 302001 ∧
      k ≤ maxRowL1 ∧
      k % 2 = 1 ∧
      ¬ (2 ∣ k) ∧
      bf16ExactMax < k ∧
      fp16ExactMax < k ∧
      ¬ IsBinFloatExact bf16Precision (k : Int) ∧
      ¬ IsBinFloatExact fp16Precision (k : Int) ∧
      IsBinFloatExact fp32Precision (k : Int) := by
  have hbf16_lt : bf16ExactMax < maxRowL1 := by
    unfold bf16ExactMax bf16Precision maxRowL1
    omega
  have hfp16_lt : fp16ExactMax < maxRowL1 := by
    unfold fp16ExactMax fp16Precision maxRowL1
    omega
  refine ⟨hbf16_lt, hfp16_lt, witnessOddDot, rfl, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · unfold witnessOddDot maxRowL1; omega
  · unfold witnessOddDot; omega
  · intro ⟨q, hq⟩
    unfold witnessOddDot at hq
    omega
  · unfold bf16ExactMax bf16Precision witnessOddDot; omega
  · unfold fp16ExactMax fp16Precision witnessOddDot; omega
  · apply odd_ge_pow_not_binfloat_exact bf16Precision witnessOddDot
    · unfold witnessOddDot; omega
    · unfold bf16Precision witnessOddDot; omega
  · apply odd_ge_pow_not_binfloat_exact fp16Precision witnessOddDot
    · unfold witnessOddDot; omega
    · unfold fp16Precision witnessOddDot; omega
  · apply natAbs_lt_pow_isBinFloatExact fp32Precision (witnessOddDot : Int)
    unfold witnessOddDot fp32Precision
    omega

/-- Any binary floating-point format with `p <= 18` significand bits (covering MXFP4 E2M1 `p=2`,
    MXFP8 E4M3 `p=4`, BF16 `p=8`, FP16 `p=11`, and TF32 `p=11`) cannot represent the QWork/1
    witness integer `302,001 <= maxRowL1` exactly. -/
theorem low_precision_formats_insufficient (p : Nat) (hp : p ≤ 18) :
    ¬ IsBinFloatExact p (witnessOddDot : Int) := by
  apply odd_ge_pow_not_binfloat_exact p witnessOddDot
  · unfold witnessOddDot; decide
  · have hmono : 2 ^ p ≤ 2 ^ 18 := Nat.pow_le_pow_right (by decide) hp
    have h18 : 2 ^ 18 ≤ witnessOddDot := by unfold witnessOddDot; decide
    exact Nat.le_trans hmono h18

/-- Helper: dot product of two replicated constant lists. -/
theorem dot_replicate (n : Nat) (a b : Int) :
    dot (List.replicate n a) (List.replicate n b) = (n : Int) * (a * b) := by
  induction n with
  | zero => simp [dot]
  | succ k ih =>
    rw [List.replicate_succ, List.replicate_succ, dot, ih, Int.natCast_succ, Int.add_mul,
      Int.one_mul, Int.add_comm]

/-- Helper: dot product distributes over concatenation when the left prefixes have equal length. -/
theorem dot_append (w1 w2 x1 x2 : List Int) (hlen : w1.length = x1.length) :
    dot (w1 ++ w2) (x1 ++ x2) = dot w1 x1 + dot w2 x2 := by
  induction w1 generalizing x1 with
  | nil =>
    cases x1 with
    | nil => simp [dot]
    | cons _ _ => simp at hlen
  | cons wi ws ih =>
    cases x1 with
    | nil => simp at hlen
    | cons xi xs =>
      simp only [List.length_cons, Nat.succ.injEq] at hlen
      simp only [List.cons_append, dot, ih xs hlen]
      omega

/-- Helper: L1 norm of a replicated constant list. -/
theorem l1Norm_replicate (n : Nat) (a : Int) :
    l1Norm (List.replicate n a) = n * a.natAbs := by
  induction n with
  | zero => simp [l1Norm]
  | succ k ih =>
    simp only [List.replicate_succ, l1Norm, ih, Nat.succ_mul]
    omega

/-- Helper: L1 norm distributes additively over list concatenation. -/
theorem l1Norm_append (w1 w2 : List Int) :
    l1Norm (w1 ++ w2) = l1Norm w1 + l1Norm w2 := by
  induction w1 with
  | nil => simp [l1Norm]
  | cons wi ws ih =>
    simp only [List.cons_append, l1Norm, ih]
    omega

/-- Explicit realized QWork/1 INT16 row witness: 303 weights all within QWork/1's measured
    `[-2096, 1808]` INT16 range (302 entries of `1000` + 1 entry of `1`, length `303 <= 3584`)
    dotted with all-`+1` binary input yields exact dot product `302,001 <= maxRowL1`,
    which is exact in FP32 and formally impossible in BF16 and FP16. -/
theorem qwork_int16_row_witness_fails_bf16_fp16 :
    ∃ (w x : List Int),
      w.length = 303 ∧
      (∀ wi ∈ w, -2096 ≤ wi ∧ wi ≤ 1808) ∧
      IsBinaryVec x ∧
      l1Norm w ≤ maxRowL1 ∧
      dot w x = 302001 ∧
      ¬ IsBinFloatExact bf16Precision (dot w x) ∧
      ¬ IsBinFloatExact fp16Precision (dot w x) ∧
      IsBinFloatExact fp32Precision (dot w x) := by
  let w : List Int := List.replicate 302 1000 ++ [1]
  let x : List Int := List.replicate 302 1 ++ [1]
  have hw_len : w.length = 303 := by
    change (List.replicate 302 (1000 : Int) ++ [1]).length = 303
    rw [List.length_append, List.length_replicate, List.length_singleton]
  have hw_range : ∀ wi ∈ w, -2096 ≤ wi ∧ wi ≤ 1808 := by
    intro wi hwi
    simp only [w, List.mem_append, List.mem_replicate, List.mem_singleton] at hwi
    rcases hwi with ⟨_, rfl⟩ | rfl <;> decide
  have hx_bin : IsBinaryVec x := by
    intro b hb
    simp only [x, List.mem_append, List.mem_replicate, List.mem_singleton] at hb
    rcases hb with ⟨_, rfl⟩ | rfl <;> exact Or.inl rfl
  have hl1 : l1Norm w ≤ maxRowL1 := by
    have hcalc : l1Norm w = 302001 := by
      change l1Norm (List.replicate 302 (1000 : Int) ++ [1]) = 302001
      rw [l1Norm_append, l1Norm_replicate]
      rfl
    rw [hcalc]
    unfold maxRowL1
    decide
  have hdot : dot w x = 302001 := by
    have hlen : (List.replicate 302 (1000 : Int)).length = (List.replicate 302 (1 : Int)).length := by
      rw [List.length_replicate, List.length_replicate]
    have hcalc : dot w x = dot (List.replicate 302 1000) (List.replicate 302 1) + dot [1] [1] :=
      dot_append (List.replicate 302 1000) [1] (List.replicate 302 1) [1] hlen
    rw [hcalc, dot_replicate]
    rfl
  refine ⟨w, x, hw_len, hw_range, hx_bin, hl1, hdot, ?_, ?_, ?_⟩
  · rw [hdot]
    exact odd_ge_pow_not_binfloat_exact bf16Precision 302001 (by decide) (by unfold bf16Precision; decide)
  · rw [hdot]
    exact odd_ge_pow_not_binfloat_exact fp16Precision 302001 (by decide) (by unfold fp16Precision; decide)
  · rw [hdot]
    exact natAbs_lt_pow_isBinFloatExact fp32Precision 302001 (by unfold fp32Precision; decide)

/-! ## 8. Headline Theorem 5: Inductive Multi-Layer & 24-Block QWork/1 Exact Chains -/

/-- A weight matrix represented as a list of integer rows. -/
abbrev WeightMatrix := List (List Int)

/-- Every row in matrix `M` has L1 norm at most `maxRowL1 = 302,002`. -/
def MatrixBounded (M : WeightMatrix) : Prop :=
  ∀ row ∈ M, l1Norm row ≤ maxRowL1

/-- Exact integer layer evaluation: matrix-vector dot product followed by `qworkSign`. -/
def evalLayerExact (M : WeightMatrix) (x : List Int) : List Int :=
  M.map (fun row => qworkSign (dot row x))

/-- Rounded IEEE-754 FP32 layer evaluation: rounded FP32 dot product followed by `qworkSign`. -/
def evalLayerFP32 (roundFP32 : Int → Int) (M : WeightMatrix) (x : List Int) : List Int :=
  M.map (fun row => qworkSign (dotFP32 roundFP32 row x))

/-- Every signed layer output is strictly a binary vector in `{-1, +1}^*`. -/
theorem evalLayerExact_is_binary (M : WeightMatrix) (x : List Int) :
    IsBinaryVec (evalLayerExact M x) := by
  intro b hb
  simp only [evalLayerExact, List.mem_map] at hb
  rcases hb with ⟨row, _, rfl⟩
  exact qworkSign_is_binary (dot row x)

/-- Single-layer exactness: for any row-L1-bounded matrix `M` and binary input `x`,
    FP32 layer evaluation equals exact integer layer evaluation and outputs a binary vector. -/
theorem evalLayerFP32_eq_exact
    (roundFP32 : Int → Int)
    (hfp : IsExactOnFP32 roundFP32)
    (M : WeightMatrix)
    (hM : MatrixBounded M)
    (x : List Int)
    (hx : IsBinaryVec x) :
    evalLayerFP32 roundFP32 M x = evalLayerExact M x ∧
      IsBinaryVec (evalLayerFP32 roundFP32 M x) := by
  have heq : evalLayerFP32 roundFP32 M x = evalLayerExact M x := by
    unfold evalLayerFP32 evalLayerExact
    apply List.map_congr_left
    intro row hrow
    exact fp32_acc_preserves_qwork_sign roundFP32 hfp row x hx (hM row hrow)
  refine ⟨heq, ?_⟩
  rw [heq]
  exact evalLayerExact_is_binary M x

/-- Exact integer evaluation of an arbitrary-depth chain of signed layers. -/
def evalChainExact : List WeightMatrix → List Int → List Int
  | [], x => x
  | M :: Ms, x => evalChainExact Ms (evalLayerExact M x)

/-- Rounded IEEE-754 FP32 evaluation of an arbitrary-depth chain of signed layers. -/
def evalChainFP32 (roundFP32 : Int → Int) : List WeightMatrix → List Int → List Int
  | [], x => x
  | M :: Ms, x => evalChainFP32 roundFP32 Ms (evalLayerFP32 roundFP32 M x)

/-- Inductive arbitrary-depth exactness chain: for ANY number of layers `L = layers.length`
    whose rows all satisfy `l1Norm row <= 302,002` and any binary input `x0 ∈ {-1, +1}^*`,
    FP32 evaluation matches exact integer evaluation across all `L` layers and preserves
    the `{-1, +1}` activation invariant at every step. -/
theorem multi_layer_exact_chain
    (roundFP32 : Int → Int)
    (hfp : IsExactOnFP32 roundFP32)
    (layers : List WeightMatrix)
    (hlayers : ∀ M ∈ layers, MatrixBounded M)
    (x0 : List Int)
    (hx0 : IsBinaryVec x0) :
    evalChainFP32 roundFP32 layers x0 = evalChainExact layers x0 ∧
      IsBinaryVec (evalChainFP32 roundFP32 layers x0) := by
  induction layers generalizing x0 with
  | nil =>
    exact ⟨rfl, hx0⟩
  | cons M Ms ih =>
    have hM : MatrixBounded M := hlayers M (List.Mem.head Ms)
    have hMs : ∀ M' ∈ Ms, MatrixBounded M' := fun M' hM' => hlayers M' (List.Mem.tail M hM')
    have hstep := evalLayerFP32_eq_exact roundFP32 hfp M hM x0 hx0
    simp only [evalChainFP32, evalChainExact, hstep.1]
    have hnextBin : IsBinaryVec (evalLayerExact M x0) := evalLayerExact_is_binary M x0
    exact ih hMs (evalLayerExact M x0) hnextBin

/-- Headline Theorem 5: Explicit 2-layer exact chain AND inductive generalization to
    arbitrary `L` layers (including QWork/1's `L = 24` layers): whenever every layer's
    rows satisfy `l1Norm row <= 302,002` and `x0 ∈ {-1, +1}^*`, FP32 evaluation equals
    exact integer evaluation and outputs `{-1, +1}^*` after 2 layers and after any
    `L = 24` layers. -/
theorem two_layer_exact_chain
    (roundFP32 : Int → Int)
    (hfp : IsExactOnFP32 roundFP32)
    (M1 M2 : WeightMatrix)
    (hM1 : MatrixBounded M1)
    (hM2 : MatrixBounded M2)
    (x0 : List Int)
    (hx0 : IsBinaryVec x0) :
    evalLayerFP32 roundFP32 M2 (evalLayerFP32 roundFP32 M1 x0) =
      evalLayerExact M2 (evalLayerExact M1 x0) ∧
      IsBinaryVec (evalLayerFP32 roundFP32 M2 (evalLayerFP32 roundFP32 M1 x0)) := by
  have hchain := multi_layer_exact_chain roundFP32 hfp [M1, M2]
    (by
      intro M hM
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hM
      rcases hM with rfl | rfl
      · exact hM1
      · exact hM2)
    x0 hx0
  simpa [evalChainFP32, evalChainExact] using hchain

/-- Direct specialization of `multi_layer_exact_chain` to `L = qworkNumLayers = 24` layers. -/
theorem qwork_24_layer_exact_chain
    (roundFP32 : Int → Int)
    (hfp : IsExactOnFP32 roundFP32)
    (layers : List WeightMatrix)
    (_hdepth : layers.length = qworkNumLayers)
    (hlayers : ∀ M ∈ layers, MatrixBounded M)
    (x0 : List Int)
    (hx0 : IsBinaryVec x0) :
    evalChainFP32 roundFP32 layers x0 = evalChainExact layers x0 ∧
      IsBinaryVec (evalChainFP32 roundFP32 layers x0) :=
  multi_layer_exact_chain roundFP32 hfp layers hlayers x0 hx0

/-! ## 9. Full Faithful 24-Block QWork/1 Gated-MLP Chain (`gate`, `up`, `down`) -/

/-- Elementwise exact integer Hadamard product (`ag * au` in QWork/1 gated MLP). -/
def hadamard : List Int → List Int → List Int
  | [], _ => []
  | _, [] => []
  | a :: as, b :: bs => (a * b) :: hadamard as bs

/-- Elementwise rounded FP32 Hadamard product. -/
def hadamardFP32 (roundFP32 : Int → Int) : List Int → List Int → List Int
  | [], _ => []
  | _, [] => []
  | a :: as, b :: bs => roundFP32 (a * b) :: hadamardFP32 roundFP32 as bs

/-- The Hadamard product of two `{-1, +1}` vectors stays strictly in `{-1, +1}`,
    and every coordinate product is exact in FP32. -/
theorem hadamardFP32_eq_exact_and_binary
    (roundFP32 : Int → Int)
    (hfp : IsExactOnFP32 roundFP32)
    (x y : List Int)
    (hx : IsBinaryVec x)
    (hy : IsBinaryVec y) :
    hadamardFP32 roundFP32 x y = hadamard x y ∧
      IsBinaryVec (hadamard x y) := by
  induction x generalizing y with
  | nil =>
    constructor
    · rfl
    · intro b hb; simp [hadamard] at hb
  | cons a as ih =>
    cases y with
    | nil =>
      constructor
      · rfl
      · intro b hb; simp [hadamard] at hb
    | cons b bs =>
      have ha : a = 1 ∨ a = -1 := hx a (List.Mem.head as)
      have hb : b = 1 ∨ b = -1 := hy b (List.Mem.head bs)
      have has : IsBinaryVec as := fun v hv => hx v (List.Mem.tail a hv)
      have hbs : IsBinaryVec bs := fun v hv => hy v (List.Mem.tail b hv)
      have hrec := ih bs has hbs
      have habBin : a * b = 1 ∨ a * b = -1 := by
        rcases ha with rfl | rfl <;> rcases hb with rfl | rfl <;> decide
      have habLt : (a * b).natAbs < fp32ExactMax := by
        rcases habBin with h | h <;> (rw [h]; unfold fp32ExactMax fp32Precision; omega)
      have habExact : roundFP32 (a * b) = a * b :=
        hfp (a * b) (natAbs_lt_pow_isBinFloatExact fp32Precision (a * b) habLt)
      constructor
      · simp only [hadamardFP32, hadamard, habExact, hrec.1]
      · intro v hv
        simp only [hadamard, List.mem_cons] at hv
        rcases hv with rfl | htail
        · exact habBin
        · exact hrec.2 v htail

/-- A single QWork/1 gated-MLP block consisting of `(gate, up, down)` INT16 matrices. -/
structure QWorkBlock where
  gate : WeightMatrix
  up   : WeightMatrix
  down : WeightMatrix

/-- All three matrices (`gate`, `up`, `down`) of a QWork/1 block satisfy the row L1 bound `<= 302,002`. -/
def QWorkBlock.Bounded (blk : QWorkBlock) : Prop :=
  MatrixBounded blk.gate ∧ MatrixBounded blk.up ∧ MatrixBounded blk.down

/-- Exact integer evaluation of one QWork/1 gated-MLP block (`exec/qwork.c` / `qwencoin_ergo_runtime.py`). -/
def evalBlockExact (blk : QWorkBlock) (x : List Int) : List Int :=
  let ag := evalLayerExact blk.gate x
  let au := evalLayerExact blk.up x
  let a  := hadamard ag au
  evalLayerExact blk.down a

/-- Rounded FP32 evaluation of one QWork/1 gated-MLP block. -/
def evalBlockFP32 (roundFP32 : Int → Int) (blk : QWorkBlock) (x : List Int) : List Int :=
  let ag := evalLayerFP32 roundFP32 blk.gate x
  let au := evalLayerFP32 roundFP32 blk.up x
  let a  := hadamardFP32 roundFP32 ag au
  evalLayerFP32 roundFP32 blk.down a

/-- Single QWork/1 gated-MLP block exactness: FP32 evaluation matches exact integer
    evaluation bit-for-bit and preserves the `{-1, +1}` activation invariant. -/
theorem evalBlockFP32_eq_exact
    (roundFP32 : Int → Int)
    (hfp : IsExactOnFP32 roundFP32)
    (blk : QWorkBlock)
    (hblk : blk.Bounded)
    (x : List Int)
    (hx : IsBinaryVec x) :
    evalBlockFP32 roundFP32 blk x = evalBlockExact blk x ∧
      IsBinaryVec (evalBlockFP32 roundFP32 blk x) := by
  have hg := evalLayerFP32_eq_exact roundFP32 hfp blk.gate hblk.1 x hx
  have hu := evalLayerFP32_eq_exact roundFP32 hfp blk.up hblk.2.1 x hx
  have hhad := hadamardFP32_eq_exact_and_binary roundFP32 hfp
    (evalLayerExact blk.gate x) (evalLayerExact blk.up x)
    (evalLayerExact_is_binary blk.gate x) (evalLayerExact_is_binary blk.up x)
  have hd := evalLayerFP32_eq_exact roundFP32 hfp blk.down hblk.2.2
    (hadamard (evalLayerExact blk.gate x) (evalLayerExact blk.up x)) hhad.2
  simp only [evalBlockFP32, evalBlockExact, hg.1, hu.1, hhad.1]
  exact hd

/-- Exact integer evaluation of a sequence of QWork/1 gated-MLP blocks. -/
def evalQWorkExact : List QWorkBlock → List Int → List Int
  | [], x => x
  | blk :: rest, x => evalQWorkExact rest (evalBlockExact blk x)

/-- Rounded FP32 evaluation of a sequence of QWork/1 gated-MLP blocks. -/
def evalQWorkFP32 (roundFP32 : Int → Int) : List QWorkBlock → List Int → List Int
  | [], x => x
  | blk :: rest, x => evalQWorkFP32 roundFP32 rest (evalBlockFP32 roundFP32 blk x)

/-- Full 24-block (72-matrix) QWork/1 gated-MLP exact chain: starting from any binary
    input `x0 ∈ {-1, +1}^*` (such as `qwork_expand(h0, nonce)`), rounded IEEE-754 FP32
    evaluation across all 24 `(gate, up, down)` blocks is 100% bit-identical to exact
    integer evaluation. -/
theorem qwork_24block_gated_mlp_exact_chain
    (roundFP32 : Int → Int)
    (hfp : IsExactOnFP32 roundFP32)
    (blocks : List QWorkBlock)
    (_hdepth : blocks.length = qworkNumLayers)
    (hblocks : ∀ blk ∈ blocks, blk.Bounded)
    (x0 : List Int)
    (hx0 : IsBinaryVec x0) :
    evalQWorkFP32 roundFP32 blocks x0 = evalQWorkExact blocks x0 ∧
      IsBinaryVec (evalQWorkFP32 roundFP32 blocks x0) := by
  have hgen : ∀ (bs : List QWorkBlock) (x : List Int),
      (∀ blk ∈ bs, blk.Bounded) → IsBinaryVec x →
      evalQWorkFP32 roundFP32 bs x = evalQWorkExact bs x ∧
        IsBinaryVec (evalQWorkFP32 roundFP32 bs x) := by
    intro bs
    induction bs with
    | nil =>
      intro x _ hx
      exact ⟨rfl, hx⟩
    | cons blk rest ih =>
      intro x hbs hx
      have hblk : blk.Bounded := hbs blk (List.Mem.head rest)
      have hrest : ∀ b ∈ rest, b.Bounded := fun b hb => hbs b (List.Mem.tail blk hb)
      have hstep := evalBlockFP32_eq_exact roundFP32 hfp blk hblk x hx
      simp only [evalQWorkFP32, evalQWorkExact, hstep.1]
      have hnextBin : IsBinaryVec (evalBlockExact blk x) := by
        rw [← hstep.1]
        exact hstep.2
      exact ih (evalBlockExact blk x) hrest hnextBin
  exact hgen blocks x0 hblocks hx0

/-! ## 10. Kernel Axiom Audits (`#print axioms` on Every Headline Theorem) -/

#print axioms qwork_fp32_exact_bound
#print axioms qwork_int32_exact_bound
#print axioms dot_natAbs_le_l1Norm
#print axioms int_sum_within_fp32_exact
#print axioms partial_sums_within_fp32_exact
#print axioms dotFP32_eq_dot
#print axioms ReduceTree.evalFP32_eq_evalExact
#print axioms fp32_preserves_qwork_sign
#print axioms unit_rounding_error_flips_zero_sign
#print axioms fp32_acc_preserves_qwork_sign
#print axioms bf16_fp16_insufficient
#print axioms low_precision_formats_insufficient
#print axioms qwork_int16_row_witness_fails_bf16_fp16
#print axioms multi_layer_exact_chain
#print axioms two_layer_exact_chain
#print axioms qwork_24_layer_exact_chain
#print axioms qwork_24block_gated_mlp_exact_chain
