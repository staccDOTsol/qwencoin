/-!
# Interactive Log-N Token Bisection & Logprob Margin Soundness

Machine-checked proofs in pure Lean 4 standard library (no external libraries)
for interactive binary-search dispute resolution between two token sequences
over horizon `T` (e.g., `T = 4096` tokens -> at most `12` interactive rounds)
and exact integer milli-nat log-probability margin adjudication at the first
divergent position.

## Headline Theorems
1. `first_divergent_index_exists_unique` — Existence and uniqueness of the
   earliest index `tStar < T` where two diverging sequences differ.
2. `bisection_step_preserves_invariant` — Each active midpoint query
   (`lo + 1 < hi`) preserves `(agree lo, ¬ agree hi)` and strictly shrinks the
   bracket width.
3. `bisection_terminates_exact_first_divergence` — Recursive binary-search
   bisection terminates at the exact unit bracket `(tStar, tStar + 1)` locating
   the unique first divergent index.
4. `bisection_round_bound_general` & `bisection_round_bound_4096` — Worst-case
   and actual interactive bisection rounds are bounded by `k` whenever
   `hi - lo ≤ 2 ^ k`, giving `≤ 12` rounds for `T = 4096`.
5. `logprob_margin_soundness` — Exact milli-nat (`Int`) margin soundness:
   high-confidence deviations (`top1 - top2 > epsTie`, `claimed ≤ top2`) are
   always rejected (`top1 - claimed > epsTie`), while near-ties within
   `epsTie` are always accepted (`isWithinMargin = true`).
-/

-- ============================================================================
-- Section 1: Prefix Agreement Predicate & Constructive Decision Procedure
-- ============================================================================

/-- Prefix agreement up to (exclusively) index `k`: sequences `a` and `b`
    emit identical tokens at every position `i < k`. -/
def agree (a b : Nat → Nat) (k : Nat) : Prop :=
  ∀ i, i < k → a i = b i

/-- Executable boolean prefix-agreement oracle for positions `0 .. k - 1`.
    Models deterministic prefix-commitment equality checks in interactive
    bisection without requiring non-constructive choice. -/
def agreeBool (a b : Nat → Nat) : Nat → Bool
  | 0 => true
  | k + 1 => agreeBool a b k && decide (a k = b k)

theorem agree_zero (a b : Nat → Nat) : agree a b 0 := by
  intro i hi
  omega

theorem agree_mono {a b : Nat → Nat} {k₁ k₂ : Nat}
    (hle : k₁ ≤ k₂) (h : agree a b k₂) : agree a b k₁ := by
  intro i hi
  exact h i (Nat.lt_of_lt_of_le hi hle)

theorem agree_succ_iff (a b : Nat → Nat) (k : Nat) :
    agree a b (k + 1) ↔ agree a b k ∧ a k = b k := by
  constructor
  · intro h
    refine ⟨agree_mono (Nat.le_succ k) h, h k (Nat.lt_succ_self k)⟩
  · rintro ⟨hk, heq⟩ i hi
    by_cases hlt : i < k
    · exact hk i hlt
    · have hi_eq : i = k := by omega
      subst hi_eq
      exact heq

theorem agreeBool_eq_true_iff (a b : Nat → Nat) (k : Nat) :
    agreeBool a b k = true ↔ agree a b k := by
  induction k with
  | zero =>
    simp [agreeBool, agree_zero]
  | succ k ih =>
    rw [agreeBool, Bool.and_eq_true, ih, decide_eq_true_iff, agree_succ_iff]

theorem agreeBool_eq_false_iff (a b : Nat → Nat) (k : Nat) :
    agreeBool a b k = false ↔ ¬ agree a b k := by
  constructor
  · intro hf hagree
    have ht : agreeBool a b k = true := (agreeBool_eq_true_iff a b k).2 hagree
    rw [hf] at ht
    cases ht
  · intro hnot
    cases h : agreeBool a b k with
    | false => rfl
    | true =>
      exact False.elim (hnot ((agreeBool_eq_true_iff a b k).1 h))

theorem not_agree_of_ne {a b : Nat → Nat} {k i : Nat}
    (hi : i < k) (hne : a i ≠ b i) : ¬ agree a b k := by
  intro hagree
  exact hne (hagree i hi)

theorem exists_ne_of_not_agree (a b : Nat → Nat) (k : Nat)
    (hnot : ¬ agree a b k) : ∃ i, i < k ∧ a i ≠ b i := by
  induction k with
  | zero =>
    exact False.elim (hnot (agree_zero a b))
  | succ k ih =>
    cases h : agreeBool a b k with
    | true =>
      have hk : agree a b k := (agreeBool_eq_true_iff a b k).1 h
      refine ⟨k, Nat.lt_succ_self k, ?_⟩
      intro heq
      exact hnot ((agree_succ_iff a b k).2 ⟨hk, heq⟩)
    | false =>
      have hnotk : ¬ agree a b k := (agreeBool_eq_false_iff a b k).1 h
      obtain ⟨i, hi, hne⟩ := ih hnotk
      exact ⟨i, Nat.lt_succ_of_lt hi, hne⟩

/-- Uniqueness of any index that is the earliest position where `a` and `b`
    differ. -/
theorem first_divergent_index_unique {a b : Nat → Nat} {t₁ t₂ : Nat}
    (h₁ : (∀ j, j < t₁ → a j = b j) ∧ a t₁ ≠ b t₁)
    (h₂ : (∀ j, j < t₂ → a j = b j) ∧ a t₂ ≠ b t₂) :
    t₁ = t₂ := by
  rcases Nat.lt_trichotomy t₁ t₂ with hlt | heq | hgt
  · exact False.elim (h₁.2 (h₂.1 t₁ hlt))
  · exact heq
  · exact False.elim (h₂.2 (h₁.1 t₂ hgt))

-- ============================================================================
-- Section 2: Theorem 1 — Existence & Uniqueness of First Divergent Index
-- ============================================================================

/-- **Theorem 1 (`first_divergent_index_exists_unique`)**:
    For any two token sequences `a b : Nat → Nat` and horizon `T : Nat`, if
    there exists some index `i < T` with `a i ≠ b i`, then there exists a
    unique index `tStar < T` such that all prior positions agree
    (`∀ j < tStar, a j = b j`) and `a tStar ≠ b tStar`. -/
theorem first_divergent_index_exists_unique
    (a b : Nat → Nat) (T : Nat)
    (hdiv : ∃ i, i < T ∧ a i ≠ b i) :
    ∃ tStar,
      (tStar < T ∧ (∀ j, j < tStar → a j = b j) ∧ a tStar ≠ b tStar) ∧
      (∀ t', (t' < T ∧ (∀ j, j < t' → a j = b j) ∧ a t' ≠ b t') → t' = tStar) := by
  have hexists : ∃ tStar, tStar < T ∧ (∀ j, j < tStar → a j = b j) ∧ a tStar ≠ b tStar := by
    induction T with
    | zero =>
      obtain ⟨i, hi, _⟩ := hdiv
      omega
    | succ n ih =>
      cases h : agreeBool a b n with
      | true =>
        have hagree : agree a b n := (agreeBool_eq_true_iff a b n).1 h
        obtain ⟨i, hi, hne⟩ := hdiv
        have hi_eq : i = n := by
          by_cases hlt : i < n
          · exact False.elim (hne (hagree i hlt))
          · omega
        subst hi_eq
        exact ⟨i, Nat.lt_succ_self i, hagree, hne⟩
      | false =>
        have hnot : ¬ agree a b n := (agreeBool_eq_false_iff a b n).1 h
        obtain ⟨tStar, htlt, hpref, hne⟩ := ih (exists_ne_of_not_agree a b n hnot)
        exact ⟨tStar, Nat.lt_succ_of_lt htlt, hpref, hne⟩
  obtain ⟨tStar, htlt, hpref, hne⟩ := hexists
  refine ⟨tStar, ⟨htlt, hpref, hne⟩, ?_⟩
  intro t' ⟨_, hpref', hne'⟩
  exact first_divergent_index_unique ⟨hpref', hne'⟩ ⟨hpref, hne⟩

-- ============================================================================
-- Section 3: Theorem 2 — Bisection Step Invariant Preservation
-- ============================================================================

/-- Single interactive bisection step on bracket `(lo, hi)`.
    Queries agreement at `mid = (lo + hi) / 2` and keeps the half-bracket that
    still brackets the first divergence. -/
def bisectStep (a b : Nat → Nat) (lo hi : Nat) : Nat × Nat :=
  let mid := (lo + hi) / 2
  if agreeBool a b mid then (mid, hi) else (lo, mid)

/-- **Theorem 2 (`bisection_step_preserves_invariant`)**:
    For any active (non-terminal) bracket `lo + 1 < hi` satisfying `agree a b lo`
    and `¬ agree a b hi`, querying `mid = (lo + hi) / 2` yields either:
    - the right half-bracket `(agree mid ∧ ¬ agree hi ∧ hi - mid < hi - lo)`, or
    - the left half-bracket `(agree lo ∧ ¬ agree mid ∧ mid - lo < hi - lo)`.
    (Note: the non-terminal guard `lo + 1 < hi`, equivalent to `hi - lo ≥ 2`,
    is exact: when `hi = lo + 1`, `mid = lo` and the bracket has already
    converged to the terminal unit interval proved in Theorem 3.) -/
theorem bisection_step_preserves_invariant
    (a b : Nat → Nat) (lo hi : Nat)
    (hgap : lo + 1 < hi)
    (hlo : agree a b lo)
    (hhi : ¬ agree a b hi) :
    let mid := (lo + hi) / 2
    (agree a b mid ∧ ¬ agree a b hi ∧ hi - mid < hi - lo) ∨
    (agree a b lo ∧ ¬ agree a b mid ∧ mid - lo < hi - lo) := by
  dsimp only
  cases h : agreeBool a b ((lo + hi) / 2) with
  | true =>
    left
    refine ⟨(agreeBool_eq_true_iff a b ((lo + hi) / 2)).1 h, hhi, ?_⟩
    omega
  | false =>
    right
    refine ⟨hlo, (agreeBool_eq_false_iff a b ((lo + hi) / 2)).1 h, ?_⟩
    omega

/-- Operational refinement of Theorem 2 directly on `bisectStep`:
    preserves `lo' < hi'`, `agree lo'`, `¬ agree hi'`, strict progress, and
    the exact halving bound `hi' - lo' ≤ (hi - lo + 1) / 2`. -/
theorem bisectStep_preserves_invariant
    (a b : Nat → Nat) (lo hi : Nat)
    (hgap : lo + 1 < hi)
    (hlo : agree a b lo)
    (hhi : ¬ agree a b hi) :
    let next := bisectStep a b lo hi
    next.1 < next.2 ∧
    agree a b next.1 ∧
    ¬ agree a b next.2 ∧
    next.2 - next.1 < hi - lo ∧
    next.2 - next.1 ≤ (hi - lo + 1) / 2 := by
  unfold bisectStep
  dsimp only
  cases h : agreeBool a b ((lo + hi) / 2) with
  | true =>
    simp only [↓reduceIte]
    refine ⟨by omega, (agreeBool_eq_true_iff a b ((lo + hi) / 2)).1 h, hhi, by omega, by omega⟩
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    refine ⟨by omega, hlo, (agreeBool_eq_false_iff a b ((lo + hi) / 2)).1 h, by omega, by omega⟩

/-- Complete dichotomy for any `lo < hi` with `agree a b lo` and `¬ agree a b hi`:
    either the bracket has already converged to the exact terminal unit interval
    `hi = lo + 1` isolating the first divergence at `lo`, or an active midpoint
    step strictly narrows the bracket while preserving the invariant. -/
theorem bisection_dichotomy_of_lt
    (a b : Nat → Nat) (lo hi : Nat)
    (hlt : lo < hi)
    (hlo : agree a b lo)
    (hhi : ¬ agree a b hi) :
    (hi = lo + 1 ∧ (∀ j, j < lo → a j = b j) ∧ a lo ≠ b lo) ∨
    (let mid := (lo + hi) / 2
     (agree a b mid ∧ ¬ agree a b hi ∧ hi - mid < hi - lo) ∨
     (agree a b lo ∧ ¬ agree a b mid ∧ mid - lo < hi - lo)) := by
  by_cases hgap : lo + 1 < hi
  · right
    exact bisection_step_preserves_invariant a b lo hi hgap hlo hhi
  · left
    have hhi_eq : hi = lo + 1 := by omega
    refine ⟨hhi_eq, hlo, ?_⟩
    intro heq
    have hsucc : agree a b (lo + 1) := (agree_succ_iff a b lo).2 ⟨hlo, heq⟩
    rw [← hhi_eq] at hsucc
    exact hhi hsucc

-- ============================================================================
-- Section 4: Theorem 3 — Termination at Exact First Divergence
-- ============================================================================

/-- Recursive interactive binary-search bisection protocol.
    Halves `(lo, hi)` until `hi ≤ lo + 1` and returns the terminal bracket. -/
def bisect (a b : Nat → Nat) (lo hi : Nat) : Nat × Nat :=
  if h : lo + 1 < hi then
    let mid := (lo + hi) / 2
    if agreeBool a b mid then
      bisect a b mid hi
    else
      bisect a b lo mid
  else
    (lo, hi)
termination_by hi - lo
decreasing_by
  all_goals omega

/-- General termination & exactness specification for `bisect` from any valid
    starting bracket `(lo, hi)` with `lo < hi`, `agree a b lo`, `¬ agree a b hi`. -/
theorem bisect_terminates_unit_bracket
    (a b : Nat → Nat) (lo hi : Nat)
    (hlt : lo < hi)
    (hlo : agree a b lo)
    (hhi : ¬ agree a b hi) :
    let res := bisect a b lo hi
    res.2 = res.1 + 1 ∧
    res.1 < hi ∧
    (∀ j, j < res.1 → a j = b j) ∧
    a res.1 ≠ b res.1 := by
  suffices ∀ d lo hi, hi - lo = d → lo < hi → agree a b lo → ¬ agree a b hi →
      let res := bisect a b lo hi
      res.2 = res.1 + 1 ∧
      res.1 < hi ∧
      (∀ j, j < res.1 → a j = b j) ∧
      a res.1 ≠ b res.1 from
    this (hi - lo) lo hi rfl hlt hlo hhi
  intro d
  induction d using Nat.strongRecOn with
  | ind d ih =>
    intro lo hi hdiff hlt hlo hhi
    unfold bisect
    split
    · next hgap =>
      dsimp only
      cases hmid : agreeBool a b ((lo + hi) / 2) with
      | true =>
        simp only [↓reduceIte]
        have hagreeMid : agree a b ((lo + hi) / 2) :=
          (agreeBool_eq_true_iff a b ((lo + hi) / 2)).1 hmid
        exact ih (hi - (lo + hi) / 2) (by omega) ((lo + hi) / 2) hi rfl (by omega) hagreeMid hhi
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        have hnotMid : ¬ agree a b ((lo + hi) / 2) :=
          (agreeBool_eq_false_iff a b ((lo + hi) / 2)).1 hmid
        have hrec := ih ((lo + hi) / 2 - lo) (by omega) lo ((lo + hi) / 2) rfl (by omega) hlo hnotMid
        refine ⟨hrec.1, by omega, hrec.2.2.1, hrec.2.2.2⟩
    · next hnotgap =>
      have hhi_eq : hi = lo + 1 := by omega
      refine ⟨hhi_eq, hlt, hlo, ?_⟩
      intro heq
      have hsucc : agree a b (lo + 1) := (agree_succ_iff a b lo).2 ⟨hlo, heq⟩
      rw [← hhi_eq] at hsucc
      exact hhi hsucc

/-- **Theorem 3 (`bisection_terminates_exact_first_divergence`)**:
    Given horizon `T` and any divergence `∃ i < T, a i ≠ b i`, recursive
    binary-search bisection `bisect a b 0 T` terminates at exact unit bracket
    `(lo, lo + 1)` where `lo < T`, `(∀ j < lo, a j = b j) ∧ a lo ≠ b lo`, and
    `lo = tStar` for the unique first divergent index `tStar`. -/
theorem bisection_terminates_exact_first_divergence
    (a b : Nat → Nat) (T : Nat)
    (hdiv : ∃ i, i < T ∧ a i ≠ b i) :
    let res := bisect a b 0 T
    res = (res.1, res.1 + 1) ∧
    res.1 < T ∧
    (∀ j, j < res.1 → a j = b j) ∧
    a res.1 ≠ b res.1 ∧
    (∀ tStar, ((∀ j, j < tStar → a j = b j) ∧ a tStar ≠ b tStar) → res.1 = tStar) := by
  obtain ⟨i, hi, hne⟩ := hdiv
  have hTpos : 0 < T := by omega
  have hnotT : ¬ agree a b T := not_agree_of_ne hi hne
  have hspec := bisect_terminates_unit_bracket a b 0 T hTpos (agree_zero a b) hnotT
  dsimp only at hspec ⊢
  refine ⟨?_, hspec.2.1, hspec.2.2.1, hspec.2.2.2, ?_⟩
  · cases hres : bisect a b 0 T with
    | mk lo hi =>
      rw [hres] at hspec
      dsimp only at hspec ⊢
      rw [hspec.1]
  · intro tStar htStar
    exact first_divergent_index_unique ⟨hspec.2.2.1, hspec.2.2.2⟩ htStar

-- ============================================================================
-- Section 5: Theorem 4 — Logarithmic Round Bound (`≤ 12` for `T = 4096`)
-- ============================================================================

/-- Exact interactive round counter for recursive bisection on bracket `(lo, hi)`. -/
def bisectRounds (a b : Nat → Nat) (lo hi : Nat) : Nat :=
  if h : lo + 1 < hi then
    let mid := (lo + hi) / 2
    1 + if agreeBool a b mid then
      bisectRounds a b mid hi
    else
      bisectRounds a b lo mid
  else
    0
termination_by hi - lo
decreasing_by
  all_goals omega

/-- Worst-case interactive bisection round count for an interval of width `w`:
    each active round (`w > 1`) shrinks the remaining width to at most
    `⌈w / 2⌉ = (w + 1) / 2`. -/
def bisectionRounds (w : Nat) : Nat :=
  if h : 1 < w then
    1 + bisectionRounds ((w + 1) / 2)
  else
    0
termination_by w
decreasing_by
  omega

theorem bisectionRounds_mono {w₁ w₂ : Nat} (hle : w₁ ≤ w₂) :
    bisectionRounds w₁ ≤ bisectionRounds w₂ := by
  suffices ∀ n w₁ w₂, w₂ = n → w₁ ≤ w₂ → bisectionRounds w₁ ≤ bisectionRounds w₂ from
    this w₂ w₁ w₂ rfl hle
  intro n
  induction n using Nat.strongRecOn with
  | ind n ih =>
    intro w₁ w₂ hEq hle
    subst hEq
    unfold bisectionRounds
    split
    · next h1 =>
      have h2 : 1 < w₂ := by omega
      simp only [h2, ↓reduceDIte]
      have hrec := ih ((w₂ + 1) / 2) (by omega) ((w₁ + 1) / 2) ((w₂ + 1) / 2) rfl (by omega)
      omega
    · omega

theorem bisectRounds_le_bisectionRounds (a b : Nat → Nat) (lo hi : Nat) :
    bisectRounds a b lo hi ≤ bisectionRounds (hi - lo) := by
  suffices ∀ d lo hi, hi - lo = d → bisectRounds a b lo hi ≤ bisectionRounds (hi - lo) from
    this (hi - lo) lo hi rfl
  intro d
  induction d using Nat.strongRecOn with
  | ind d ih =>
    intro lo hi hdiff
    unfold bisectRounds
    split
    · next hgap =>
      have hw : 1 < hi - lo := by omega
      rw [bisectionRounds]
      simp only [hw, ↓reduceDIte]
      cases hmid : agreeBool a b ((lo + hi) / 2) with
      | true =>
        simp only [↓reduceIte]
        have hrec := ih (hi - (lo + hi) / 2) (by omega) ((lo + hi) / 2) hi rfl
        have hmono : bisectionRounds (hi - (lo + hi) / 2) ≤ bisectionRounds ((hi - lo + 1) / 2) :=
          bisectionRounds_mono (by omega)
        omega
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        have hrec := ih ((lo + hi) / 2 - lo) (by omega) lo ((lo + hi) / 2) rfl
        have hmono : bisectionRounds ((lo + hi) / 2 - lo) ≤ bisectionRounds ((hi - lo + 1) / 2) :=
          bisectionRounds_mono (by omega)
        omega
    · omega

/-- Worst-case `bisectionRounds` satisfies `w ≤ 2 ^ k → bisectionRounds w ≤ k`. -/
theorem bisectionRounds_le_of_le_pow2 (w k : Nat) (hle : w ≤ 2 ^ k) :
    bisectionRounds w ≤ k := by
  induction k generalizing w with
  | zero =>
    have hle1 : w ≤ 1 := by simpa using hle
    unfold bisectionRounds
    split
    · omega
    · exact Nat.zero_le 0
  | succ k ih =>
    unfold bisectionRounds
    split
    · next h1 =>
      have hpow : 2 ^ (k + 1) = 2 * 2 ^ k := by
        rw [Nat.pow_succ, Nat.mul_comm]
      have hhalf : (w + 1) / 2 ≤ 2 ^ k := by omega
      have hrec := ih ((w + 1) / 2) hhalf
      omega
    · omega

/-- **Theorem 4a (`bisection_round_bound_general`)**:
    For any token sequences `a, b`, bracket `(lo, hi)`, and exponent `k`,
    whenever `hi - lo ≤ 2 ^ k`, both the worst-case bound and the actual
    interactive bisection round count satisfy `≤ k`. -/
theorem bisection_round_bound_general
    (a b : Nat → Nat) (lo hi k : Nat)
    (hle : hi - lo ≤ 2 ^ k) :
    bisectRounds a b lo hi ≤ k ∧ bisectionRounds (hi - lo) ≤ k := by
  have hbound : bisectionRounds (hi - lo) ≤ k :=
    bisectionRounds_le_of_le_pow2 (hi - lo) k hle
  have hactual : bisectRounds a b lo hi ≤ bisectionRounds (hi - lo) :=
    bisectRounds_le_bisectionRounds a b lo hi
  exact ⟨Nat.le_trans hactual hbound, hbound⟩

/-- Tightness of `bisectionRounds`: for any exact power of two `2 ^ k`,
    `bisectionRounds (2 ^ k) = k`, confirming the round counter is exact `⌈log₂ w⌉`
    and not a vacuous constant. -/
theorem bisectionRounds_pow2 (k : Nat) : bisectionRounds (2 ^ k) = k := by
  induction k with
  | zero =>
    unfold bisectionRounds
    simp
  | succ k ih =>
    have hpos : 0 < 2 ^ k := Nat.pow_pos (by decide : 0 < 2)
    have hpow : 2 ^ (k + 1) = 2 * 2 ^ k := by
      rw [Nat.pow_succ, Nat.mul_comm]
    have hgt1 : 1 < 2 ^ (k + 1) := by omega
    have hhalf : (2 ^ (k + 1) + 1) / 2 = 2 ^ k := by omega
    rw [bisectionRounds]
    simp only [hgt1, ↓reduceDIte, hhalf, ih]
    omega

/-- Exact value at 4096 tokens: `bisectionRounds 4096 = 12`. -/
theorem bisectionRounds_4096_eq_12 : bisectionRounds 4096 = 12 := by
  have h4096 : (4096 : Nat) = 2 ^ 12 := by decide
  rw [h4096]
  exact bisectionRounds_pow2 12

/-- **Theorem 4b (`bisection_round_bound_4096`)**:
    For a 4096-token generation horizon (`4096 = 2 ^ 12`), interactive
    bisection requires at most `12` rounds (`bisectionRounds 4096 ≤ 12`),
    and for any sequences `a, b` and bracket with `hi - lo ≤ 4096`,
    `bisectRounds a b lo hi ≤ 12`. -/
theorem bisection_round_bound_4096 :
    bisectionRounds 4096 ≤ 12 ∧
    ∀ (a b : Nat → Nat) (lo hi : Nat), hi - lo ≤ 4096 → bisectRounds a b lo hi ≤ 12 := by
  have h4096 : (4096 : Nat) ≤ 2 ^ 12 := by decide
  refine ⟨bisectionRounds_le_of_le_pow2 4096 12 h4096, ?_⟩
  intro a b lo hi hle
  exact (bisection_round_bound_general a b lo hi 12 (Nat.le_trans hle h4096)).1

-- ============================================================================
-- Section 6: Theorem 5 — Exact Milli-Nat Logprob Margin Soundness
-- ============================================================================

/-- Exact integer milli-nat margin acceptance predicate at the bisected
    first divergent token position.
    Returns `true` iff `top1 - claimed ≤ epsTie` (in exact milli-nats, zero
    floating-point rounding). -/
def isWithinMargin (top1 claimed epsTie : Int) : Bool :=
  decide (top1 - claimed ≤ epsTie)

theorem isWithinMargin_eq_true_iff (top1 claimed epsTie : Int) :
    isWithinMargin top1 claimed epsTie = true ↔ top1 - claimed ≤ epsTie := by
  unfold isWithinMargin
  exact decide_eq_true_iff

theorem isWithinMargin_eq_false_iff (top1 claimed epsTie : Int) :
    isWithinMargin top1 claimed epsTie = false ↔ top1 - claimed > epsTie := by
  unfold isWithinMargin
  rw [decide_eq_false_iff_not, Int.not_le]

/-- **Theorem 5 (`logprob_margin_soundness`)**:
    In exact integer milli-nats (`Int`):
    1. **High-confidence fraud detection**: If `top1 ≥ top2`,
       `top1 - top2 > epsTie` (high-confidence verifier argmax), and
       `claimed ≤ top2` (worker emitted a non-argmax token), then
       `top1 - claimed > epsTie` and `isWithinMargin top1 claimed epsTie = false`
       (every non-argmax deviation is caught).
    2. **Zero false slashes on cross-GPU near-ties**: Conversely, if
       `top1 - claimed ≤ epsTie`, then `isWithinMargin top1 claimed epsTie = true`
       (benign cross-GPU near-tie flips within `epsTie` are never slashed). -/
theorem logprob_margin_soundness
    (top1 top2 claimed epsTie : Int) :
    ((top1 ≥ top2 ∧ top1 - top2 > epsTie ∧ claimed ≤ top2) →
      (top1 - claimed > epsTie ∧ isWithinMargin top1 claimed epsTie = false)) ∧
    ((top1 - claimed ≤ epsTie) →
      isWithinMargin top1 claimed epsTie = true) := by
  constructor
  · rintro ⟨_, hgap, hclaimed⟩
    have hsub : top1 - top2 ≤ top1 - claimed := Int.sub_le_sub_left hclaimed top1
    have hgt : top1 - claimed > epsTie := Int.lt_of_lt_of_le hgap hsub
    exact ⟨hgt, (isWithinMargin_eq_false_iff top1 claimed epsTie).2 hgt⟩
  · intro hle
    exact (isWithinMargin_eq_true_iff top1 claimed epsTie).2 hle

/-- Corollary: A genuine top-1 / top-2 near-tie (`top1 - top2 ≤ epsTie`) where
    cross-GPU float non-associativity selects the rank-2 token (`claimed = top2`)
    is always accepted (`isWithinMargin = true`). -/
theorem near_tie_top2_zero_false_slash
    (top1 top2 epsTie : Int)
    (hnear : top1 - top2 ≤ epsTie) :
    isWithinMargin top1 top2 epsTie = true :=
  (logprob_margin_soundness top1 top2 top2 epsTie).2 hnear

-- ============================================================================
-- Section 7: End-to-End Composition Corollary
-- ============================================================================

/-- Combined end-to-end corollary uniting Theorems 1–5:
    For any diverging sequences `a, b` within horizon `T ≤ 2 ^ k`, interactive
    bisection locates the unique first divergent index `tStar < T` in at most
    `k` rounds, and exact milli-nat margin adjudication at `tStar` simultaneously
    catches high-confidence deviations and prevents false slashes on near-ties. -/
theorem bisection_end_to_end_soundness
    (a b : Nat → Nat) (T k : Nat)
    (hT : T ≤ 2 ^ k)
    (hdiv : ∃ i, i < T ∧ a i ≠ b i)
    (top1 top2 claimed epsTie : Int) :
    let res := bisect a b 0 T
    res = (res.1, res.1 + 1) ∧
    res.1 < T ∧
    (∀ j, j < res.1 → a j = b j) ∧
    a res.1 ≠ b res.1 ∧
    bisectRounds a b 0 T ≤ k ∧
    ((top1 ≥ top2 ∧ top1 - top2 > epsTie ∧ claimed ≤ top2) →
      isWithinMargin top1 claimed epsTie = false) ∧
    ((top1 - claimed ≤ epsTie) →
      isWithinMargin top1 claimed epsTie = true) := by
  have hterm := bisection_terminates_exact_first_divergence a b T hdiv
  have hrounds := (bisection_round_bound_general a b 0 T k (by omega)).1
  have hmargin := logprob_margin_soundness top1 top2 claimed epsTie
  dsimp only at hterm ⊢
  refine ⟨hterm.1, hterm.2.1, hterm.2.2.1, hterm.2.2.2.1, hrounds, ?_, hmargin.2⟩
  intro hfraud
  exact (hmargin.1 hfraud).2

-- ============================================================================
-- Section 8: Kernel Dependency Audit (`#print axioms` on EVERY Headline Theorem)
-- ============================================================================

#print axioms first_divergent_index_exists_unique
#print axioms bisection_step_preserves_invariant
#print axioms bisection_dichotomy_of_lt
#print axioms bisection_terminates_exact_first_divergence
#print axioms bisection_round_bound_general
#print axioms bisectionRounds_4096_eq_12
#print axioms bisection_round_bound_4096
#print axioms logprob_margin_soundness
#print axioms near_tie_top2_zero_false_slash
#print axioms bisection_end_to_end_soundness
