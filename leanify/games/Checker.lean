/-
Executable Equilibrium Checker, Untrusted Support-Enumeration Finder (re-checked),
and Host Proof `check G σ s = true ↔ Equilibrium s G σ` (Spec 03, core Lean v4.36.0).
-/

import Init.Data.Rat.Basic
import Init.Data.Rat.Lemmas
import Sha256
import Core

namespace Leanify.Games

/-! ## Bounded Quantifiers and Cartesian Profile Enumeration -/

/-- Bounded universal quantifier over `0 .. n-1`. -/
def allBelow (n : Nat) (f : Nat → Bool) : Bool :=
  match n with
  | 0 => true
  | k + 1 => allBelow k f && f k

theorem allBelow_eq_true (n : Nat) (f : Nat → Bool) :
    allBelow n f = true ↔ ∀ i, i < n → f i = true := by
  induction n with
  | zero =>
    simp [allBelow]
  | succ k ih =>
    simp only [allBelow, Bool.and_eq_true, ih]
    constructor
    · rintro ⟨hprev, hk⟩ i hi
      by_cases hlt : i < k
      · exact hprev i hlt
      · have heq : i = k := by omega
        subst heq; exact hk
    · intro h
      exact ⟨fun i hi => h i (by omega), h k (by omega)⟩

/-- Enumerate all pure action profiles matching action counts `actions`. -/
def allProfiles : List Nat → List (List Nat)
  | [] => [[]]
  | a :: rest =>
      let subs := allProfiles rest
      (List.range a).flatMap fun x => subs.map (x :: ·)

theorem mem_allProfiles_iff (actions prof : List Nat) :
    prof ∈ allProfiles actions ↔
      (prof.length = actions.length ∧
       ∀ p, p < actions.length → prof.getD p 0 < actions.getD p 0) := by
  induction actions generalizing prof with
  | nil =>
    simp only [allProfiles, List.mem_singleton, List.length_nil]
    constructor
    · intro h; subst h; exact ⟨rfl, fun _ hp => by omega⟩
    · rintro ⟨hlen, _⟩
      exact List.eq_nil_of_length_eq_zero hlen
  | cons a rest ih =>
    simp only [allProfiles, List.mem_flatMap, List.mem_range, List.mem_map, List.length_cons]
    constructor
    · rintro ⟨x, hx, sub, hsub, rfl⟩
      have ⟨hslen, hsbounds⟩ := (ih sub).1 hsub
      refine ⟨by simp [hslen], ?_⟩
      intro p hp
      match p with
      | 0 => simpa [List.getD] using hx
      | p + 1 =>
        have hp' : p < rest.length := by omega
        simpa [List.getD] using hsbounds p hp'
    · rintro ⟨hlen, hbounds⟩
      match prof with
      | [] => simp at hlen
      | x :: xs =>
        have hx : x < a := by simpa [List.getD] using hbounds 0 (by omega)
        have hxs : xs ∈ allProfiles rest := by
          apply (ih xs).2
          refine ⟨by simp at hlen; omega, ?_⟩
          intro p hp
          simpa [List.getD] using hbounds (p + 1) (by omega)
        exact ⟨x, hx, xs, hxs, rfl⟩

/-! ## Executable Checker Components -/

def checkWf (G : Game) : Bool :=
  decide (G.numPlayers > 0) &&
  decide (G.actions.length = G.numPlayers) &&
  allBelow G.numPlayers (fun p => decide (G.actions.getD p 0 > 0)) &&
  decide (G.payoffs.length = totalProfiles G.actions * G.numPlayers)

theorem checkWf_iff (G : Game) : checkWf G = true ↔ G.wf := by
  unfold checkWf Game.wf
  simp only [Bool.and_eq_true, decide_eq_true_eq, allBelow_eq_true, and_assoc]

def checkValidPure (G : Game) (prof : List Nat) : Bool :=
  decide (prof.length = G.numPlayers) &&
  allBelow G.numPlayers (fun p => decide (prof.getD p 0 < G.actions.getD p 0))

theorem checkValidPure_iff (G : Game) (prof : List Nat) :
    checkValidPure G prof = true ↔ validPureProfile G prof := by
  unfold checkValidPure validPureProfile
  simp only [Bool.and_eq_true, decide_eq_true_eq, allBelow_eq_true]

def checkAgreesExcept (n p : Nat) (prof τ : List Nat) : Bool :=
  decide (τ.length = n) &&
  allBelow n (fun q => decide (q = p) || decide (prof.getD q 0 = τ.getD q 0))

theorem checkAgreesExcept_iff (n p : Nat) (prof τ : List Nat) :
    checkAgreesExcept n p prof τ = true ↔ agreesExcept n p prof τ := by
  unfold checkAgreesExcept agreesExcept
  simp only [Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq, allBelow_eq_true]
  constructor
  · rintro ⟨hlen, hall⟩
    refine ⟨hlen, fun q hq hne => ?_⟩
    rcases hall q hq with heq | hval
    · exact absurd heq hne
    · exact hval
  · rintro ⟨hlen, hall⟩
    refine ⟨hlen, fun q hq => ?_⟩
    by_cases hqp : q = p
    · exact Or.inl hqp
    · exact Or.inr (hall q hq hqp)

def checkValidDist (xs : List Rat) (n : Nat) : Bool :=
  decide (xs.length = n) &&
  allBelow n (fun i => decide ((0 : Rat) ≤ xs.getD i 0)) &&
  decide (sumRat xs = 1)

theorem checkValidDist_iff (xs : List Rat) (n : Nat) :
    checkValidDist xs n = true ↔ validDist xs n := by
  unfold checkValidDist validDist
  simp only [Bool.and_eq_true, decide_eq_true_eq, allBelow_eq_true, and_assoc]

/-- Executable decision procedure `check : Game → Profile → Strength → Bool`
    covering all four equilibrium strengths of Spec 03. -/
def check (G : Game) (σ : Profile) (s : Strength) : Bool :=
  match s, σ with
  | .bestReply p τ, .pure prof =>
      checkWf G &&
      checkValidPure G prof &&
      decide (p < G.numPlayers) &&
      checkAgreesExcept G.numPlayers p prof τ &&
      allBelow (G.actions.getD p 0) (fun a =>
        decide (G.payoff (deviate prof p a) p ≤ G.payoff prof p))
  | .dominant, .pure prof =>
      checkWf G &&
      checkValidPure G prof &&
      allBelow G.numPlayers (fun p =>
        (allProfiles G.actions).all (fun τ =>
          allBelow (G.actions.getD p 0) (fun a =>
            decide (G.payoff (deviate τ p a) p ≤ G.payoff (deviate τ p (prof.getD p 0)) p))))
  | .pureNash, .pure prof =>
      checkWf G &&
      checkValidPure G prof &&
      allBelow G.numPlayers (fun p =>
        allBelow (G.actions.getD p 0) (fun a =>
          decide (G.payoff (deviate prof p a) p ≤ G.payoff prof p)))
  | .mixedNash k, .mixed x y =>
      let n0 := G.actions.getD 0 0
      let n1 := G.actions.getD 1 0
      let v0 := expectedPayoff0 G x y
      let v1 := expectedPayoff1 G x y
      checkWf G &&
      decide (G.numPlayers = 2) &&
      decide (k > 0) &&
      checkValidDist x n0 &&
      checkValidDist y n1 &&
      decide (supportSize x ≤ k) &&
      decide (supportSize y ≤ k) &&
      allBelow n0 (fun i => decide (expectedPayoff0Pure G i y ≤ v0)) &&
      allBelow n0 (fun i =>
        decide (¬ ((0 : Rat) < x.getD i 0)) || decide (expectedPayoff0Pure G i y = v0)) &&
      allBelow n1 (fun j => decide (expectedPayoff1Pure G x j ≤ v1)) &&
      allBelow n1 (fun j =>
        decide (¬ ((0 : Rat) < y.getD j 0)) || decide (expectedPayoff1Pure G x j = v1))
  | _, _ => false

/-! ## HOST PROOF: `check G σ s = true ↔ Equilibrium s G σ` -/

/-- Host Proof (Spec 03): the executable checker `check` matches the mathematical
    `Equilibrium` predicate across all four strengths. -/
theorem check_iff_equilibrium (G : Game) (σ : Profile) (s : Strength) :
    check G σ s = true ↔ Equilibrium s G σ := by
  cases s with
  | bestReply p τ =>
    cases σ with
    | mixed x y => simp [check, Equilibrium]
    | pure prof =>
      unfold check Equilibrium
      simp only [Bool.and_eq_true, checkWf_iff, checkValidPure_iff,
                 checkAgreesExcept_iff, decide_eq_true_eq, allBelow_eq_true, and_assoc]
  | dominant =>
    cases σ with
    | mixed x y => simp [check, Equilibrium]
    | pure prof =>
      unfold check Equilibrium
      simp only [Bool.and_eq_true, checkWf_iff, checkValidPure_iff,
                 allBelow_eq_true, List.all_eq_true, decide_eq_true_eq]
      constructor
      · rintro ⟨⟨hwf, hval⟩, hall⟩
        refine ⟨hwf, hval, ?_⟩
        intro p hp τ hτ a ha
        have hmem : τ ∈ allProfiles G.actions := by
          rw [mem_allProfiles_iff, hwf.2.1]
          exact hτ
        exact hall p hp τ hmem a ha
      · rintro ⟨hwf, hval, hall⟩
        refine ⟨⟨hwf, hval⟩, ?_⟩
        intro p hp τ hmem a ha
        have hτ : validPureProfile G τ := by
          have hm := (mem_allProfiles_iff G.actions τ).1 hmem
          rw [hwf.2.1] at hm
          exact hm
        exact hall p hp τ hτ a ha
  | pureNash =>
    cases σ with
    | mixed x y => simp [check, Equilibrium]
    | pure prof =>
      unfold check Equilibrium
      simp only [Bool.and_eq_true, checkWf_iff, checkValidPure_iff,
                 allBelow_eq_true, decide_eq_true_eq, and_assoc]
  | mixedNash k =>
    cases σ with
    | pure prof => simp [check, Equilibrium]
    | mixed x y =>
      unfold check Equilibrium
      simp only [Bool.and_eq_true, Bool.or_eq_true, checkWf_iff, checkValidDist_iff,
                 decide_eq_true_eq, allBelow_eq_true]
      constructor
      · rintro ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hwf, h2⟩, hk⟩, hdx⟩, hdy⟩, hsx⟩, hsy⟩, hbr0⟩, hind0⟩, hbr1⟩, hind1⟩
        refine ⟨hwf, h2, hk, hdx, hdy, hsx, hsy, hbr0, ?_, hbr1, ?_⟩
        · intro i hi hpos
          rcases hind0 i hi with hnot | heq
          · exact absurd hpos hnot
          · exact heq
        · intro j hj hpos
          rcases hind1 j hj with hnot | heq
          · exact absurd hpos hnot
          · exact heq
      · rintro ⟨hwf, h2, hk, hdx, hdy, hsx, hsy, hbr0, hind0, hbr1, hind1⟩
        refine ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hwf, h2⟩, hk⟩, hdx⟩, hdy⟩, hsx⟩, hsy⟩, hbr0⟩, ?_⟩, hbr1⟩, ?_⟩
        · intro i hi
          by_cases hpos : (0 : Rat) < x.getD i 0
          · exact Or.inr (hind0 i hi hpos)
          · exact Or.inl hpos
        · intro j hj
          by_cases hpos : (0 : Rat) < y.getD j 0
          · exact Or.inr (hind1 j hj hpos)
          · exact Or.inl hpos

/-! ## Untrusted Finders (Always Re-Checked by `check`) -/

/-- Untrusted pure Nash finder: scans all pure profiles and re-checks with `check`. -/
def findPureNash (G : Game) : Option (List Nat) :=
  if checkWf G then
    (allProfiles G.actions).find? (fun prof => check G (.pure prof) .pureNash)
  else
    none

/-- Soundness of `findPureNash` follows directly from the re-check and the Host Proof. -/
theorem findPureNash_sound (G : Game) (prof : List Nat)
    (h : findPureNash G = some prof) :
    Equilibrium .pureNash G (.pure prof) := by
  unfold findPureNash at h
  split at h
  · have hchk := List.find?_some h
    exact (check_iff_equilibrium G (.pure prof) .pureNash).1 hchk
  · cases h

/-- Enumerate all non-empty subsets of `{0 .. n-1}` of size exactly `sz`. -/
def subsetsOfSize (n sz : Nat) : List (List Nat) :=
  go 0 n sz
where
  go (start len : Nat) : Nat → List (List Nat)
  | 0 => [[]]
  | k + 1 =>
    match len with
    | 0 => []
    | m + 1 =>
      let withCur := (go (start + 1) m k).map (start :: ·)
      let withoutCur := go (start + 1) m (k + 1)
      withCur ++ withoutCur

/-- Enumerate all non-empty subsets of `{0 .. n-1}` of size `1 .. min n maxK`. -/
def nonEmptySubsetsUpTo (n maxK : Nat) : List (List Nat) :=
  let hi := Nat.min n maxK
  (List.range hi).flatMap fun idx => subsetsOfSize n (idx + 1)

/-- Scale a rational row by scalar `c`. -/
def scaleRow (c : Rat) (row : List Rat) : List Rat :=
  row.map (fun v => c * v)

/-- Subtract `factor * pivotRow` from `row`. -/
def elimRow (row pivotRow : List Rat) (factor : Rat) : List Rat :=
  List.zipWith (fun a b => a - factor * b) row pivotRow

/-- Exact `Rat` Gaussian elimination on an `m × (m + 1)` augmented matrix `[A | b]`.
    Returns `some x` if the square system has a unique solution, `none` if singular. -/
def solveSquareRat (mat : List (List Rat)) : Option (List Rat) :=
  let m := mat.length
  match forwardElim 0 m mat with
  | none => none
  | some upper => backSub m upper
where
  findPivot (col : Nat) : List (List Rat) → Option (List Rat × List (List Rat))
  | [] => none
  | r :: rs =>
    if r.getD col 0 != 0 then
      some (r, rs)
    else
      match findPivot col rs with
      | none => none
      | some (piv, rest) => some (piv, r :: rest)

  forwardElim (col : Nat) : Nat → List (List Rat) → Option (List (List Rat))
  | 0, rows => some rows
  | fuel + 1, rows =>
    let prefixRows := rows.take col
    let suffixRows := rows.drop col
    match findPivot col suffixRows with
    | none => none
    | some (piv, below) =>
      let pv := piv.getD col 0
      let normPiv := scaleRow (1 / pv) piv
      let newBelow := below.map fun r =>
        let f := r.getD col 0
        if f == 0 then r else elimRow r normPiv f
      forwardElim (col + 1) fuel (prefixRows ++ normPiv :: newBelow)

  sumTail (m start : Nat) (r sol : List Rat) : Rat :=
    sumTailLoop start r sol (m - start)

  sumTailLoop (idx : Nat) (r sol : List Rat) : Nat → Rat
  | 0 => 0
  | f + 1 =>
    r.getD idx 0 * sol.getD idx 0 + sumTailLoop (idx + 1) r sol f

  backSubGo (m rowIdx : Nat) : Nat → List (List Rat) → List Rat → Option (List Rat)
  | 0, _, sol => some sol
  | fuel + 1, rows, sol =>
    let r := rows.getD rowIdx []
    let rhs := r.getD m 0
    let dot := sumTail m (rowIdx + 1) r sol
    let val := rhs - dot
    let sol' := sol.set rowIdx val
    if rowIdx == 0 then some sol'
    else backSubGo m (rowIdx - 1) fuel rows sol'

  backSub (m : Nat) (upper : List (List Rat)) : Option (List Rat) :=
    backSubGo m (m - 1) m upper (List.replicate m (0 : Rat))

/-- Expand support probabilities into a full length-`n` distribution vector. -/
def expandSupportDist (n : Nat) (supp : List Nat) (probs : List Rat) : List Rat :=
  let pairs := List.zip supp probs
  (List.range n).map fun idx =>
    match pairs.find? (fun p => p.1 == idx) with
    | some (_, v) => v
    | none => 0

/-- Build and solve the indifference linear system for a candidate equal-size support pair `(s0, s1)`. -/
def solveSupportPair (G : Game) (s0 s1 : List Nat) : Option (List Rat × List Rat) :=
  if s0.length != s1.length || s0.isEmpty then none
  else
    let k := s0.length
    -- System for y (k+1 unknowns: y_j for j in s1, plus v0):
    --   sum_{j in s1} u0(i, j) * y_j - 1 * v0 = 0  for i in s0
    --   sum_{j in s1} 1 * y_j + 0 * v0 = 1
    let matY : List (List Rat) :=
      (s0.map fun i => (s1.map fun j => G.payoff [i, j] 0) ++ [(-1 : Rat), (0 : Rat)]) ++
      [List.replicate k (1 : Rat) ++ [(0 : Rat), (1 : Rat)]]
    -- System for x (k+1 unknowns: x_i for i in s0, plus v1):
    --   sum_{i in s0} u1(i, j) * x_i - 1 * v1 = 0  for j in s1
    --   sum_{i in s0} 1 * x_i + 0 * v1 = 1
    let matX : List (List Rat) :=
      (s1.map fun j => (s0.map fun i => G.payoff [i, j] 1) ++ [(-1 : Rat), (0 : Rat)]) ++
      [List.replicate k (1 : Rat) ++ [(0 : Rat), (1 : Rat)]]
    match solveSquareRat matY, solveSquareRat matX with
    | some solY, some solX =>
      let y := expandSupportDist (G.actions.getD 1 0) s1 (solY.take k)
      let x := expandSupportDist (G.actions.getD 0 0) s0 (solX.take k)
      some (x, y)
    | _, _ => none

/-- Untrusted 2-player support-enumeration finder for `MixedNash maxK`.
    Every candidate produced by exact `Rat` Gaussian elimination is **re-checked**
    by `check G (.mixed x y) (.mixedNash maxK)` before being returned. -/
def findMixedNash (G : Game) (maxK : Nat) : Option (List Rat × List Rat) :=
  if !(checkWf G && decide (G.numPlayers = 2) && decide (maxK > 0)) then
    none
  else
    let n0 := G.actions.getD 0 0
    let n1 := G.actions.getD 1 0
    let hi := Nat.min (Nat.min n0 n1) maxK
    let candidates :=
      (List.range hi).flatMap fun idx =>
        let sz := idx + 1
        let ss0 := subsetsOfSize n0 sz
        let ss1 := subsetsOfSize n1 sz
        ss0.flatMap fun s0 =>
          ss1.filterMap fun s1 =>
            solveSupportPair G s0 s1
    candidates.find? fun xy => check G (.mixed xy.1 xy.2) (.mixedNash maxK)

/-- Soundness of `findMixedNash`: any output is certified `Equilibrium (.mixedNash maxK) G`,
    regardless of how the untrusted solver found it. -/
theorem findMixedNash_sound (G : Game) (maxK : Nat) (x y : List Rat)
    (h : findMixedNash G maxK = some (x, y)) :
    Equilibrium (.mixedNash maxK) G (.mixed x y) := by
  unfold findMixedNash at h
  split at h
  · cases h
  · have hchk := List.find?_some h
    exact (check_iff_equilibrium G (.mixed x y) (.mixedNash maxK)).1 hchk

end Leanify.Games
