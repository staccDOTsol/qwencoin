/-
Spec 03: Nash Agency — Core Game Theory Library (core Lean v4.36.0).

Four core definitions:
  - `Game` (finite players, finite actions, exact `Rat` payoffs; plus `ExtensiveGame` with `InfoSet`)
  - `Strategy` (information set -> action; beliefs about others and Nature are strategies too)
  - `Match` (profile evaluated on payoffs plus every unilateral deviation)
  - `Equilibrium` (match certificate at one of four strengths:
      `bestReply τ`, `dominant`, `pureNash`, `mixedNash k`)

Plus canonical `encodeGame`, `gameHash` (pure Lean SHA-256), `Act`,
all composing lemmas (weakening allowed), and impossibility of strengthening.
-/

import Init.Data.Rat.Basic
import Init.Data.Rat.Lemmas
import Sha256

namespace Leanify.Games

open Sha256

/-! ## Finite Normal-Form Games -/

/-- Total number of joint pure action profiles for action counts `actions`. -/
def totalProfiles : List Nat → Nat
  | [] => 1
  | a :: rest => a * totalProfiles rest

/-- Mixed-radix index of a joint pure profile `prof` under action counts `actions`. -/
def profileIndex : List Nat → List Nat → Nat
  | [], _ => 0
  | _ :: as, [] => 0 * totalProfiles as
  | _ :: as, x :: xs => x * totalProfiles as + profileIndex as xs

/-- A finite normal-form game with exact `Rat` payoffs.
    `payoffs` is stored in profile-major, player-minor order:
    entry `profileIndex actions prof * numPlayers + p` is player `p`'s payoff. -/
structure Game where
  numPlayers : Nat
  actions : List Nat
  payoffs : List Rat
  deriving DecidableEq, Repr

/-- Well-formedness of a finite normal-form game:
    at least 1 player, positive finite action count per player, exact payoff table size. -/
def Game.wf (G : Game) : Prop :=
  G.numPlayers > 0 ∧
  G.actions.length = G.numPlayers ∧
  (∀ p, p < G.numPlayers → G.actions.getD p 0 > 0) ∧
  G.payoffs.length = totalProfiles G.actions * G.numPlayers

/-- Look up player `p`'s payoff under joint pure profile `prof`. -/
def Game.payoff (G : Game) (prof : List Nat) (p : Nat) : Rat :=
  G.payoffs.getD (profileIndex G.actions prof * G.numPlayers + p) 0

/-- Canonical binary encoding of a normal-form `Game`:
    magic `"QWG1"` || u32(numPlayers) || u32(actions[p])... || encodeRat(payoffs[i])... -/
def encodeGame (G : Game) : List UInt8 :=
  [0x51, 0x57, 0x47, 0x31] ++
  encodeU32 G.numPlayers ++
  G.actions.flatMap encodeU32 ++
  G.payoffs.flatMap encodeRat

/-- Cryptographic commitment `hash(G) = SHA-256(encodeGame G)` as a Lean term. -/
def gameHash (G : Game) : Digest :=
  sha256 (encodeGame G)

/-- Hex string form of `gameHash G`. -/
def gameHashHex (G : Game) : String :=
  sha256Hex (encodeGame G)

/-! ## Extensive-Form Games and Information Sets -/

/-- Three information set classes from Spec 04:
    hidden unrevealed leaves, partial endorsements on an open trick, or common knowledge. -/
inductive InfoSetKind where
  | closedHand
  | openTrick
  | commonKnowledge
  deriving DecidableEq, Repr

/-- An information set in an extensive-form game. -/
structure InfoSet where
  id : Nat
  player : Nat
  kind : InfoSetKind
  numActions : Nat
  deriving DecidableEq, Repr

/-- A finite extensive-form game tree with decision nodes, Nature chance moves, and terminal payoffs. -/
inductive ExtNode where
  | terminal (payoffs : List Rat)
  | decision (infoSetId : Nat) (branches : List ExtNode)
  | chance (probs : List Rat) (branches : List ExtNode)
  deriving Repr

/-- A finite extensive-form game: finite players, information sets, game tree, and off-path leaves. -/
structure ExtensiveGame where
  numPlayers : Nat
  infoSets : List InfoSet
  root : ExtNode
  /-- Off-path script/branch leaves committed in the game (load-bearing per Spec 04). -/
  offPathLeaves : List (List UInt8)
  deriving Repr

/-- Strategy in an extensive game: function from an information set ID to an action index.
    Beliefs about other players and about Nature are represented as strategies too. -/
abbrev ExtStrategy := Nat → Nat

/-- Nature strategy / belief over chance nodes (maps node/clock index to Nature's move). -/
abbrev NatureStrategy := Nat → Nat

/-- Player belief profile: assigns an `ExtStrategy` to every other player and a `NatureStrategy` to Nature. -/
structure BeliefProfile where
  playerStrategies : Nat → ExtStrategy
  natureStrategy : NatureStrategy

/-- Canonical encoding of an `InfoSet`. -/
def encodeInfoSet (is : InfoSet) : List UInt8 :=
  let kindByte : UInt8 := match is.kind with
    | .closedHand => 0
    | .openTrick => 1
    | .commonKnowledge => 2
  encodeU32 is.id ++ encodeU32 is.player ++ [kindByte] ++ encodeU32 is.numActions

/-- Canonical encoding of an `ExtNode` (fuel-bounded structural recursion). -/
def encodeExtNode : ExtNode → List UInt8
  | .terminal ps => [0x01] ++ encodeU32 ps.length ++ ps.flatMap encodeRat
  | .decision sid bs => [0x02] ++ encodeU32 sid ++ encodeU32 bs.length ++ encodeList bs
  | .chance pr bs =>
      [0x03] ++ encodeU32 pr.length ++ pr.flatMap encodeRat ++
      encodeU32 bs.length ++ encodeList bs
where
  encodeList : List ExtNode → List UInt8
  | [] => []
  | n :: ns => encodeExtNode n ++ encodeList ns

/-- Canonical encoding of an `ExtensiveGame` including its off-path leaves. -/
def encodeExtensiveGame (eg : ExtensiveGame) : List UInt8 :=
  [0x51, 0x57, 0x45, 0x31] ++
  encodeU32 eg.numPlayers ++
  encodeU32 eg.infoSets.length ++ eg.infoSets.flatMap encodeInfoSet ++
  encodeExtNode eg.root ++
  encodeU32 eg.offPathLeaves.length ++ eg.offPathLeaves.flatMap encodeBytes

/-- SHA-256 hash of an extensive-form game (includes off-path leaves). -/
def extensiveGameHash (eg : ExtensiveGame) : Digest :=
  sha256 (encodeExtensiveGame eg)

/-! ## Profiles, Deviations, and Matches -/

/-- Strategy profile: either a pure profile (one action index per player)
    or a 2-player exact-`Rat` mixed profile `(p0, p1)`. -/
inductive Profile where
  | pure (actions : List Nat)
  | mixed (p0 p1 : List Rat)
  deriving DecidableEq, Repr

/-- Replace player `p`'s action in a pure profile with `altAction`. -/
def deviate (prof : List Nat) (p altAction : Nat) : List Nat :=
  prof.set p altAction

/-- Valid pure action profile for game `G`. -/
def validPureProfile (G : Game) (prof : List Nat) : Prop :=
  prof.length = G.numPlayers ∧
  ∀ p, p < G.numPlayers → prof.getD p 0 < G.actions.getD p 0

/-- Two pure profiles agree on every player other than `p`. -/
def agreesExcept (n p : Nat) (prof τ : List Nat) : Prop :=
  τ.length = n ∧ ∀ q, q < n → q ≠ p → prof.getD q 0 = τ.getD q 0

/-- A single unilateral deviation record inside a `Match`. -/
structure Deviation where
  player : Nat
  altAction : Nat
  basePayoff : Rat
  devPayoff : Rat
  deriving DecidableEq, Repr

/-- `Match`: evaluates a pure profile on the payoff plus every unilateral deviation. -/
structure Match where
  game : Game
  profile : List Nat
  payoffs : List Rat
  deviations : List Deviation
  deriving DecidableEq, Repr

/-- Construct the full `Match` (base payoffs + all unilateral deviations) for a pure profile. -/
def evalMatch (G : Game) (prof : List Nat) : Match :=
  let players := List.range G.numPlayers
  let basePayoffs := players.map fun p => G.payoff prof p
  let devs := players.flatMap fun p =>
    let base := G.payoff prof p
    (List.range (G.actions.getD p 0)).map fun a =>
      { player := p
      , altAction := a
      , basePayoff := base
      , devPayoff := G.payoff (deviate prof p a) p }
  { game := G, profile := prof, payoffs := basePayoffs, deviations := devs }

/-! ## Mixed-Strategy Helpers (2-player exact `Rat`) -/

/-- Exact sum of a list of rationals. -/
def sumRat : List Rat → Rat
  | [] => 0
  | x :: xs => x + sumRat xs

/-- Number of strictly positive entries (support size) in a rational distribution. -/
def supportSize : List Rat → Nat
  | [] => 0
  | x :: xs => (if (0 : Rat) < x then 1 else 0) + supportSize xs

/-- Valid finite probability distribution of length `n` over `Rat`. -/
def validDist (xs : List Rat) (n : Nat) : Prop :=
  xs.length = n ∧
  (∀ i, i < n → (0 : Rat) ≤ xs.getD i 0) ∧
  sumRat xs = 1

/-- Exact expected payoff for player 0 playing pure action `i` against player 1's mixed strategy `y`. -/
def expectedPayoff0Pure (G : Game) (i : Nat) (y : List Rat) : Rat :=
  go 0 y
where
  go (j : Nat) : List Rat → Rat
  | [] => 0
  | yj :: ys => yj * G.payoff [i, j] 0 + go (j + 1) ys

/-- Exact expected payoff for player 0 under mixed profile `(x, y)`. -/
def expectedPayoff0 (G : Game) (x y : List Rat) : Rat :=
  go 0 x
where
  go (i : Nat) : List Rat → Rat
  | [] => 0
  | xi :: xs => xi * expectedPayoff0Pure G i y + go (i + 1) xs

/-- Exact expected payoff for player 1 playing pure action `j` against player 0's mixed strategy `x`. -/
def expectedPayoff1Pure (G : Game) (x : List Rat) (j : Nat) : Rat :=
  go 0 x
where
  go (i : Nat) : List Rat → Rat
  | [] => 0
  | xi :: xs => xi * G.payoff [i, j] 1 + go (i + 1) xs

/-- Exact expected payoff for player 1 under mixed profile `(x, y)`. -/
def expectedPayoff1 (G : Game) (x y : List Rat) : Rat :=
  go 0 y
where
  go (j : Nat) : List Rat → Rat
  | [] => 0
  | yj :: ys => yj * expectedPayoff1Pure G x j + go (j + 1) ys

/-- Singleton-support (point-mass) distribution of length `n` putting probability `1` on action `a`. -/
def pointDist (n a : Nat) : List Rat :=
  (List.range n).map fun i => if i = a then (1 : Rat) else (0 : Rat)

/-! ## Equilibrium Strengths and Definition -/

/-- The four equilibrium certificate strengths of Spec 03.
    `bestReply player τ` explicitly retains the opposing strategy hypothesis `τ`. -/
inductive Strength where
  | bestReply (player : Nat) (opponents : List Nat)
  | dominant
  | pureNash
  | mixedNash (k : Nat)
  deriving DecidableEq, Repr

/-- The `Equilibrium` proposition for each of the four certificate strengths. -/
def Equilibrium (s : Strength) (G : Game) (σ : Profile) : Prop :=
  match s, σ with
  | .bestReply p τ, .pure prof =>
      G.wf ∧
      validPureProfile G prof ∧
      p < G.numPlayers ∧
      agreesExcept G.numPlayers p prof τ ∧
      ∀ a, a < G.actions.getD p 0 → G.payoff (deviate prof p a) p ≤ G.payoff prof p
  | .dominant, .pure prof =>
      G.wf ∧
      validPureProfile G prof ∧
      ∀ p, p < G.numPlayers →
        ∀ τ, validPureProfile G τ →
          ∀ a, a < G.actions.getD p 0 →
            G.payoff (deviate τ p a) p ≤ G.payoff (deviate τ p (prof.getD p 0)) p
  | .pureNash, .pure prof =>
      G.wf ∧
      validPureProfile G prof ∧
      ∀ p, p < G.numPlayers →
        ∀ a, a < G.actions.getD p 0 →
          G.payoff (deviate prof p a) p ≤ G.payoff prof p
  | .mixedNash k, .mixed x y =>
      G.wf ∧
      G.numPlayers = 2 ∧
      k > 0 ∧
      validDist x (G.actions.getD 0 0) ∧
      validDist y (G.actions.getD 1 0) ∧
      supportSize x ≤ k ∧
      supportSize y ≤ k ∧
      (∀ i, i < G.actions.getD 0 0 → expectedPayoff0Pure G i y ≤ expectedPayoff0 G x y) ∧
      (∀ i, i < G.actions.getD 0 0 → (0 : Rat) < x.getD i 0 →
        expectedPayoff0Pure G i y = expectedPayoff0 G x y) ∧
      (∀ j, j < G.actions.getD 1 0 → expectedPayoff1Pure G x j ≤ expectedPayoff1 G x y) ∧
      (∀ j, j < G.actions.getD 1 0 → (0 : Rat) < y.getD j 0 →
        expectedPayoff1Pure G x j = expectedPayoff1 G x y)
  | _, _ => False

/-! ## `Act`: Certified Agency Tagged with Strength and `hash(G)` -/

/-- An `Act` is a game `G`, a strategy profile `σ`, a certificate strength `s`,
    a proof `Equilibrium s G σ`, and the canonical `gameHash G`. -/
structure Act (G : Game) (σ : Profile) (s : Strength) where
  cert : Equilibrium s G σ
  hash : Digest
  hash_eq : hash = gameHash G

/-- Smart constructor attaching the canonical `gameHash G` to a certified equilibrium. -/
def Act.mkCertified {G : Game} {σ : Profile} {s : Strength} (c : Equilibrium s G σ) :
    Act G σ s :=
  ⟨c, gameHash G, rfl⟩

/-! ## Helper Lemmas on Lists and `Rat` -/

theorem list_getD_eq_getElem {α : Type} (xs : List α) (i : Nat) (d : α) (hi : i < xs.length) :
    xs.getD i d = xs[i] := by
  simp [List.getD, hi]

theorem deviate_self (prof : List Nat) (p : Nat) (hp : p < prof.length) :
    deviate prof p (prof.getD p 0) = prof := by
  unfold deviate
  rw [list_getD_eq_getElem prof p 0 hp]
  exact List.set_getElem_self hp

theorem sumRat_append (xs ys : List Rat) : sumRat (xs ++ ys) = sumRat xs + sumRat ys := by
  induction xs with
  | nil => simp [sumRat, Rat.zero_add]
  | cons x xs ih => simp [sumRat, ih, Rat.add_assoc]

theorem supportSize_append (xs ys : List Rat) :
    supportSize (xs ++ ys) = supportSize xs + supportSize ys := by
  induction xs with
  | nil => simp [supportSize]
  | cons x xs ih => simp [supportSize, ih, Nat.add_assoc]

theorem list_range_map_pointDist_len (n a : Nat) : (pointDist n a).length = n := by
  simp [pointDist]

theorem pointDist_getD (n a i : Nat) (hi : i < n) :
    (pointDist n a).getD i 0 = if i = a then (1 : Rat) else (0 : Rat) := by
  unfold pointDist
  rw [list_getD_eq_getElem _ i 0 (by simp [hi])]
  simp

theorem pointDist_sumRat (n a : Nat) (ha : a < n) : sumRat (pointDist n a) = 1 := by
  unfold pointDist
  suffices ∀ m k, (if k < m then (1 : Rat) else 0) =
      sumRat ((List.range m).map fun i => if i = k then (1 : Rat) else 0) by
    have h := (this n a).symm
    simp [ha] at h
    exact h
  intro m
  induction m with
  | zero => intro k; simp [sumRat]
  | succ m ih =>
    intro k
    rw [List.range_succ, List.map_append, sumRat_append]
    simp only [List.map_cons, List.map_nil, sumRat, Rat.add_zero]
    rw [← ih k]
    by_cases hkm : k < m
    · have hne : m ≠ k := by omega
      have hlt : k < m + 1 := by omega
      simp [hkm, hlt, hne, Rat.add_zero]
    · by_cases heq : k = m
      · subst heq
        simp [Rat.zero_add]
      · have hne : m ≠ k := by omega
        have hlt : ¬ (k < m + 1) := by omega
        simp [hkm, hlt, hne, Rat.add_zero]

theorem pointDist_supportSize (n a : Nat) (ha : a < n) : supportSize (pointDist n a) = 1 := by
  unfold pointDist
  suffices ∀ m k, (if k < m then 1 else 0) =
      supportSize ((List.range m).map fun i => if i = k then (1 : Rat) else 0) by
    have h := (this n a).symm
    simp [ha] at h
    exact h
  intro m
  induction m with
  | zero => intro k; simp [supportSize]
  | succ m ih =>
    intro k
    rw [List.range_succ, List.map_append, supportSize_append]
    simp only [List.map_cons, List.map_nil, supportSize, Nat.add_zero]
    rw [← ih k]
    by_cases hkm : k < m
    · have hne : m ≠ k := by omega
      have hlt : k < m + 1 := by omega
      simp [hkm, hlt, hne]
    · by_cases heq : k = m
      · subst heq
        have h1 : (0 : Rat) < 1 := by decide
        simp [h1]
      · have hne : m ≠ k := by omega
        have hlt : ¬ (k < m + 1) := by omega
        simp [hkm, hlt, hne]

theorem pointDist_valid (n a : Nat) (ha : a < n) : validDist (pointDist n a) n := by
  refine ⟨list_range_map_pointDist_len n a, ?_, pointDist_sumRat n a ha⟩
  intro i hi
  rw [pointDist_getD n a i hi]
  split
  · decide
  · decide

theorem expectedPayoff0Pure_go_append (G : Game) (i start : Nat) (ys zs : List Rat) :
    expectedPayoff0Pure.go G i start (ys ++ zs) =
      expectedPayoff0Pure.go G i start ys +
      expectedPayoff0Pure.go G i (start + ys.length) zs := by
  induction ys generalizing start with
  | nil => simp [expectedPayoff0Pure.go, Rat.zero_add]
  | cons y ys ih =>
    simp only [List.cons_append, expectedPayoff0Pure.go, List.length_cons]
    rw [ih (start + 1)]
    rw [show start + 1 + ys.length = start + (ys.length + 1) by omega]
    exact (Rat.add_assoc _ _ _).symm

theorem expectedPayoff0_go_append (G : Game) (y : List Rat) (start : Nat) (xs zs : List Rat) :
    expectedPayoff0.go G y start (xs ++ zs) =
      expectedPayoff0.go G y start xs +
      expectedPayoff0.go G y (start + xs.length) zs := by
  induction xs generalizing start with
  | nil => simp [expectedPayoff0.go, Rat.zero_add]
  | cons x xs ih =>
    simp only [List.cons_append, expectedPayoff0.go, List.length_cons]
    rw [ih (start + 1)]
    rw [show start + 1 + xs.length = start + (xs.length + 1) by omega]
    exact (Rat.add_assoc _ _ _).symm

theorem expectedPayoff1Pure_go_append (G : Game) (j start : Nat) (xs zs : List Rat) :
    expectedPayoff1Pure.go G j start (xs ++ zs) =
      expectedPayoff1Pure.go G j start xs +
      expectedPayoff1Pure.go G j (start + xs.length) zs := by
  induction xs generalizing start with
  | nil => simp [expectedPayoff1Pure.go, Rat.zero_add]
  | cons x xs ih =>
    simp only [List.cons_append, expectedPayoff1Pure.go, List.length_cons]
    rw [ih (start + 1)]
    rw [show start + 1 + xs.length = start + (xs.length + 1) by omega]
    exact (Rat.add_assoc _ _ _).symm

theorem expectedPayoff1_go_append (G : Game) (x : List Rat) (start : Nat) (ys zs : List Rat) :
    expectedPayoff1.go G x start (ys ++ zs) =
      expectedPayoff1.go G x start ys +
      expectedPayoff1.go G x (start + ys.length) zs := by
  induction ys generalizing start with
  | nil => simp [expectedPayoff1.go, Rat.zero_add]
  | cons y ys ih =>
    simp only [List.cons_append, expectedPayoff1.go, List.length_cons]
    rw [ih (start + 1)]
    rw [show start + 1 + ys.length = start + (ys.length + 1) by omega]
    exact (Rat.add_assoc _ _ _).symm

theorem expectedPayoff0Pure_pointDist (G : Game) (i n b : Nat) (hb : b < n) :
    expectedPayoff0Pure G i (pointDist n b) = G.payoff [i, b] 0 := by
  unfold expectedPayoff0Pure pointDist
  suffices ∀ m, expectedPayoff0Pure.go G i 0
      ((List.range m).map fun j => if j = b then (1 : Rat) else 0) =
      if b < m then G.payoff [i, b] 0 else 0 by
    simpa [hb] using this n
  intro m
  induction m with
  | zero => simp [expectedPayoff0Pure.go]
  | succ m ih =>
    rw [List.range_succ, List.map_append, expectedPayoff0Pure_go_append]
    simp only [List.length_map, List.length_range, Nat.zero_add, List.map_cons, List.map_nil,
               expectedPayoff0Pure.go, Rat.add_zero]
    rw [ih]
    by_cases hbm : b < m
    · have hne : m ≠ b := by omega
      have hlt : b < m + 1 := by omega
      simp [hbm, hlt, hne, Rat.zero_mul, Rat.add_zero]
    · by_cases heq : b = m
      · subst heq
        simp [Rat.one_mul, Rat.zero_add]
      · have hne : m ≠ b := by omega
        have hlt : ¬ (b < m + 1) := by omega
        simp [hbm, hlt, hne, Rat.zero_mul, Rat.add_zero]

theorem expectedPayoff0_pointDist (G : Game) (n0 a : Nat) (ha : a < n0) (y : List Rat) :
    expectedPayoff0 G (pointDist n0 a) y = expectedPayoff0Pure G a y := by
  unfold expectedPayoff0 pointDist
  suffices ∀ m, expectedPayoff0.go G y 0
      ((List.range m).map fun i => if i = a then (1 : Rat) else 0) =
      if a < m then expectedPayoff0Pure G a y else 0 by
    simpa [ha] using this n0
  intro m
  induction m with
  | zero => simp [expectedPayoff0.go]
  | succ m ih =>
    rw [List.range_succ, List.map_append, expectedPayoff0_go_append]
    simp only [List.length_map, List.length_range, Nat.zero_add, List.map_cons, List.map_nil,
               expectedPayoff0.go, Rat.add_zero]
    rw [ih]
    by_cases ham : a < m
    · have hne : m ≠ a := by omega
      have hlt : a < m + 1 := by omega
      simp [ham, hlt, hne, Rat.zero_mul, Rat.add_zero]
    · by_cases heq : a = m
      · subst heq
        simp [Rat.one_mul, Rat.zero_add]
      · have hne : m ≠ a := by omega
        have hlt : ¬ (a < m + 1) := by omega
        simp [ham, hlt, hne, Rat.zero_mul, Rat.add_zero]

theorem expectedPayoff1Pure_pointDist (G : Game) (n0 a j : Nat) (ha : a < n0) :
    expectedPayoff1Pure G (pointDist n0 a) j = G.payoff [a, j] 1 := by
  unfold expectedPayoff1Pure pointDist
  suffices ∀ m, expectedPayoff1Pure.go G j 0
      ((List.range m).map fun i => if i = a then (1 : Rat) else 0) =
      if a < m then G.payoff [a, j] 1 else 0 by
    simpa [ha] using this n0
  intro m
  induction m with
  | zero => simp [expectedPayoff1Pure.go]
  | succ m ih =>
    rw [List.range_succ, List.map_append, expectedPayoff1Pure_go_append]
    simp only [List.length_map, List.length_range, Nat.zero_add, List.map_cons, List.map_nil,
               expectedPayoff1Pure.go, Rat.add_zero]
    rw [ih]
    by_cases ham : a < m
    · have hne : m ≠ a := by omega
      have hlt : a < m + 1 := by omega
      simp [ham, hlt, hne, Rat.zero_mul, Rat.add_zero]
    · by_cases heq : a = m
      · subst heq
        simp [Rat.one_mul, Rat.zero_add]
      · have hne : m ≠ a := by omega
        have hlt : ¬ (a < m + 1) := by omega
        simp [ham, hlt, hne, Rat.zero_mul, Rat.add_zero]

theorem expectedPayoff1_pointDist (G : Game) (x : List Rat) (n1 b : Nat) (hb : b < n1) :
    expectedPayoff1 G x (pointDist n1 b) = expectedPayoff1Pure G x b := by
  unfold expectedPayoff1 pointDist
  suffices ∀ m, expectedPayoff1.go G x 0
      ((List.range m).map fun j => if j = b then (1 : Rat) else 0) =
      if b < m then expectedPayoff1Pure G x b else 0 by
    simpa [hb] using this n1
  intro m
  induction m with
  | zero => simp [expectedPayoff1.go]
  | succ m ih =>
    rw [List.range_succ, List.map_append, expectedPayoff1_go_append]
    simp only [List.length_map, List.length_range, Nat.zero_add, List.map_cons, List.map_nil,
               expectedPayoff1.go, Rat.add_zero]
    rw [ih]
    by_cases hbm : b < m
    · have hne : m ≠ b := by omega
      have hlt : b < m + 1 := by omega
      simp [hbm, hlt, hne, Rat.zero_mul, Rat.add_zero]
    · by_cases heq : b = m
      · subst heq
        simp [Rat.one_mul, Rat.zero_add]
      · have hne : m ≠ b := by omega
        have hlt : ¬ (b < m + 1) := by omega
        simp [hbm, hlt, hne, Rat.zero_mul, Rat.add_zero]

/-! ## Composing Lemmas (Spec 03) -/

/-- Lemma 1: Dominance implies Pure Nash. -/
theorem dominant_implies_pureNash {G : Game} {σ : Profile} :
    Equilibrium .dominant G σ → Equilibrium .pureNash G σ := by
  cases σ with
  | mixed x y => intro h; exact False.elim h
  | pure prof =>
    rintro ⟨hwf, hval, hdom⟩
    refine ⟨hwf, hval, ?_⟩
    intro p hp a ha
    have h := hdom p hp prof hval a ha
    have hlen : p < prof.length := by rw [hval.1]; exact hp
    rw [deviate_self prof p hlen] at h
    exact h

/-- Lemma 2: Pure Nash implies Best Reply to the equilibrium partners. -/
theorem pureNash_implies_bestReply {G : Game} {prof : List Nat}
    (h : Equilibrium .pureNash G (.pure prof)) (p : Nat) (hp : p < G.numPlayers) :
    Equilibrium (.bestReply p prof) G (.pure prof) := by
  rcases h with ⟨hwf, hval, hpn⟩
  refine ⟨hwf, hval, hp, ⟨hval.1, fun _ _ _ => rfl⟩, hpn p hp⟩

/-- Lemma 3: A singleton-support mixed equilibrium is equivalent to Pure Nash. -/
theorem singleton_mixedNash_iff_pureNash {G : Game} {k a b : Nat}
    (h2 : G.numPlayers = 2) (hk : k > 0)
    (ha : a < G.actions.getD 0 0) (hb : b < G.actions.getD 1 0) :
    Equilibrium (.mixedNash k) G
      (.mixed (pointDist (G.actions.getD 0 0) a) (pointDist (G.actions.getD 1 0) b)) ↔
    Equilibrium .pureNash G (.pure [a, b]) := by
  let n0 := G.actions.getD 0 0
  let n1 := G.actions.getD 1 0
  constructor
  · rintro ⟨hwf, _, _, _, _, _, _, hbr0, _, hbr1, _⟩
    refine ⟨hwf, ?_, ?_⟩
    · refine ⟨by simp [h2], ?_⟩
      intro p hp
      rw [h2] at hp
      match p with
      | 0 => simpa [List.getD] using ha
      | 1 => simpa [List.getD] using hb
      | p + 2 => omega
    · intro p hp alt halt
      rw [h2] at hp
      match p with
      | 0 =>
        have h0 := hbr0 alt halt
        rw [expectedPayoff0Pure_pointDist G alt n1 b hb,
            expectedPayoff0_pointDist G n0 a ha _,
            expectedPayoff0Pure_pointDist G a n1 b hb] at h0
        simpa [deviate] using h0
      | 1 =>
        have h1 := hbr1 alt halt
        rw [expectedPayoff1Pure_pointDist G n0 a alt ha,
            expectedPayoff1_pointDist G _ n1 b hb,
            expectedPayoff1Pure_pointDist G n0 a b ha] at h1
        simpa [deviate] using h1
      | p + 2 => omega
  · rintro ⟨hwf, _, hpn⟩
    refine ⟨hwf, h2, hk, pointDist_valid n0 a ha, pointDist_valid n1 b hb,
            by rw [pointDist_supportSize n0 a ha]; omega,
            by rw [pointDist_supportSize n1 b hb]; omega,
            ?_, ?_, ?_, ?_⟩
    · intro i hi
      rw [expectedPayoff0Pure_pointDist G i n1 b hb,
          expectedPayoff0_pointDist G n0 a ha _,
          expectedPayoff0Pure_pointDist G a n1 b hb]
      have h0 := hpn 0 (by omega) i hi
      simpa [deviate] using h0
    · intro i hi hpos
      rw [pointDist_getD n0 a i hi] at hpos
      by_cases hia : i = a
      · subst hia
        rw [expectedPayoff0_pointDist G n0 i ha _]
      · simp [hia] at hpos
    · intro j hj
      rw [expectedPayoff1Pure_pointDist G n0 a j ha,
          expectedPayoff1_pointDist G _ n1 b hb,
          expectedPayoff1Pure_pointDist G n0 a b ha]
      have h1 := hpn 1 (by omega) j hj
      simpa [deviate] using h1
    · intro j hj hpos
      rw [pointDist_getD n1 b j hj] at hpos
      by_cases hjb : j = b
      · subst hjb
        rw [expectedPayoff1_pointDist G _ n1 j hb]
      · simp [hjb] at hpos

/-! ## Weakening Combinators on `Act` -/

/-- Weakening Dominant -> PureNash is permitted. -/
def Act.weakenDominantToPureNash {G : Game} {σ : Profile} (act : Act G σ .dominant) :
    Act G σ .pureNash :=
  { cert := dominant_implies_pureNash act.cert
  , hash := act.hash
  , hash_eq := act.hash_eq }

/-- Weakening PureNash -> BestReply (retaining equilibrium partners) is permitted. -/
def Act.weakenPureNashToBestReply {G : Game} {prof : List Nat}
    (act : Act G (.pure prof) .pureNash) (p : Nat) (hp : p < G.numPlayers) :
    Act G (.pure prof) (.bestReply p prof) :=
  { cert := pureNash_implies_bestReply act.cert p hp
  , hash := act.hash
  , hash_eq := act.hash_eq }

/-- Lifting PureNash -> singleton MixedNash k (k >= 1) is permitted. -/
def Act.weakenPureNashToMixedNash {G : Game} {k a b : Nat}
    (act : Act G (.pure [a, b]) .pureNash)
    (h2 : G.numPlayers = 2) (hk : k > 0)
    (ha : a < G.actions.getD 0 0) (hb : b < G.actions.getD 1 0) :
    Act G (.mixed (pointDist (G.actions.getD 0 0) a) (pointDist (G.actions.getD 1 0) b))
      (.mixedNash k) :=
  { cert := (singleton_mixedNash_iff_pureNash h2 hk ha hb).2 act.cert
  , hash := act.hash
  , hash_eq := act.hash_eq }

/-! ## Strengthening Is Impossible (Proved Counterexamples) -/

/-- Counterexample 1 (asymmetric 2x2): player 0 best-replies to player 1 playing 0,
    but player 1 strictly prefers deviating from 0 to 1. -/
def ceBestReplyGame : Game :=
  { numPlayers := 2
  , actions := [2, 2]
  , payoffs := [1, 0,  0, 2,  0, 0,  0, 0] }

theorem strengthen_bestReply_to_pureNash_impossible :
    ∃ (G : Game) (prof : List Nat) (p : Nat),
      Equilibrium (.bestReply p prof) G (.pure prof) ∧
      ¬ Equilibrium .pureNash G (.pure prof) := by
  refine ⟨ceBestReplyGame, [0, 0], 0, ?_, ?_⟩
  · refine ⟨?_, ?_, by decide, ⟨rfl, fun _ _ _ => rfl⟩, ?_⟩
    · refine ⟨by decide, rfl, ?_, rfl⟩
      intro p hp
      match p with
      | 0 => decide
      | 1 => decide
      | p + 2 => simp [ceBestReplyGame] at hp; omega
    · refine ⟨rfl, ?_⟩
      intro p hp
      match p with
      | 0 => decide
      | 1 => decide
      | p + 2 => simp [ceBestReplyGame] at hp; omega
    · intro a ha
      match a with
      | 0 => decide
      | 1 => decide
      | a + 2 => simp [ceBestReplyGame, List.getD] at ha; omega
  · intro hpn
    have hdev := hpn.2.2 1 (by decide) 1 (by decide)
    exact absurd hdev (by decide)

/-- Counterexample 2 (Battle of the Sexes / Coordination):
    (0,0) is a Pure Nash equilibrium, but action 0 is NOT dominant against action 1. -/
def ceCoordinationGame : Game :=
  { numPlayers := 2
  , actions := [2, 2]
  , payoffs := [2, 2,  0, 0,  0, 0,  1, 1] }

theorem strengthen_pureNash_to_dominant_impossible :
    ∃ (G : Game) (prof : List Nat),
      Equilibrium .pureNash G (.pure prof) ∧
      ¬ Equilibrium .dominant G (.pure prof) := by
  refine ⟨ceCoordinationGame, [0, 0], ?_, ?_⟩
  · refine ⟨?_, ?_, ?_⟩
    · refine ⟨by decide, rfl, ?_, rfl⟩
      intro p hp
      match p with
      | 0 => decide
      | 1 => decide
      | p + 2 => simp [ceCoordinationGame] at hp; omega
    · refine ⟨rfl, ?_⟩
      intro p hp
      match p with
      | 0 => decide
      | 1 => decide
      | p + 2 => simp [ceCoordinationGame] at hp; omega
    · intro p hp a ha
      match p, a with
      | 0, 0 => decide
      | 0, 1 => decide
      | 1, 0 => decide
      | 1, 1 => decide
      | 0, a + 2 => simp [ceCoordinationGame, List.getD] at ha; omega
      | 1, a + 2 => simp [ceCoordinationGame, List.getD] at ha; omega
      | p + 2, _ => simp [ceCoordinationGame] at hp; omega
  · intro hdom
    have hval11 : validPureProfile ceCoordinationGame [1, 1] := by
      refine ⟨rfl, ?_⟩
      intro p hp
      match p with
      | 0 => decide
      | 1 => decide
      | p + 2 => simp [ceCoordinationGame] at hp; omega
    have h := hdom.2.2 0 (by decide) [1, 1] hval11 1 (by decide)
    exact absurd h (by decide)

/-- Counterexample 3 (Matching Pennies):
    has a unique MixedNash 2 equilibrium `(1/2, 1/2)` and NO PureNash equilibrium at all. -/
def matchingPennies : Game :=
  { numPlayers := 2
  , actions := [2, 2]
  , payoffs := [1, -1,  -1, 1,  -1, 1,  1, -1] }

private def halfRat : Rat := mkRat 1 2

theorem matchingPennies_no_pureNash :
    ∀ prof, ¬ Equilibrium .pureNash matchingPennies (.pure prof) := by
  intro prof hpn
  rcases hpn with ⟨_, ⟨hlen, hbounds⟩, hdev⟩
  match prof with
  | [a, b] =>
    have ha : a < 2 := hbounds 0 (by decide)
    have hb : b < 2 := hbounds 1 (by decide)
    match a, b with
    | 0, 0 => exact absurd (hdev 1 (by decide) 1 (by decide)) (by decide)
    | 0, 1 => exact absurd (hdev 0 (by decide) 1 (by decide)) (by decide)
    | 1, 0 => exact absurd (hdev 0 (by decide) 0 (by decide)) (by decide)
    | 1, 1 => exact absurd (hdev 1 (by decide) 0 (by decide)) (by decide)
    | a + 2, _ => omega
    | _, b + 2 => omega
  | [] => simp [matchingPennies] at hlen
  | [_] => simp [matchingPennies] at hlen
  | _ :: _ :: _ :: _ => simp [matchingPennies] at hlen

theorem matchingPennies_mixed_eq :
    Equilibrium (.mixedNash 2) matchingPennies (.mixed [halfRat, halfRat] [halfRat, halfRat]) := by
  have hhalf_pos : (0 : Rat) < halfRat := by decide
  have hhalf_ge : (0 : Rat) ≤ halfRat := by decide
  have hsum : sumRat [halfRat, halfRat] = 1 := by
    simp [sumRat, halfRat, Rat.add_def, mkRat, Rat.normalize, Rat.maybeNormalize]
  have hsupp : supportSize [halfRat, halfRat] = 2 := by
    simp [supportSize, hhalf_pos]
  have hp00 : expectedPayoff0Pure matchingPennies 0 [halfRat, halfRat] = 0 := by
    simp [expectedPayoff0Pure, expectedPayoff0Pure.go, matchingPennies, Game.payoff,
          profileIndex, totalProfiles, halfRat,
          Rat.mul_def, Rat.add_def, mkRat, Rat.normalize, Rat.maybeNormalize]
  have hp01 : expectedPayoff0Pure matchingPennies 1 [halfRat, halfRat] = 0 := by
    simp [expectedPayoff0Pure, expectedPayoff0Pure.go, matchingPennies, Game.payoff,
          profileIndex, totalProfiles, halfRat,
          Rat.mul_def, Rat.add_def, mkRat, Rat.normalize, Rat.maybeNormalize]
  have hp0 : expectedPayoff0 matchingPennies [halfRat, halfRat] [halfRat, halfRat] = 0 := by
    simp only [expectedPayoff0, expectedPayoff0.go, hp00, hp01, Rat.mul_zero, Rat.add_zero]
  have hp10 : expectedPayoff1Pure matchingPennies [halfRat, halfRat] 0 = 0 := by
    simp [expectedPayoff1Pure, expectedPayoff1Pure.go, matchingPennies, Game.payoff,
          profileIndex, totalProfiles, halfRat,
          Rat.mul_def, Rat.add_def, mkRat, Rat.normalize, Rat.maybeNormalize]
  have hp11 : expectedPayoff1Pure matchingPennies [halfRat, halfRat] 1 = 0 := by
    simp [expectedPayoff1Pure, expectedPayoff1Pure.go, matchingPennies, Game.payoff,
          profileIndex, totalProfiles, halfRat,
          Rat.mul_def, Rat.add_def, mkRat, Rat.normalize, Rat.maybeNormalize]
  have hp1 : expectedPayoff1 matchingPennies [halfRat, halfRat] [halfRat, halfRat] = 0 := by
    simp only [expectedPayoff1, expectedPayoff1.go, hp10, hp11, Rat.mul_zero, Rat.add_zero]
  refine ⟨?_, rfl, by decide, ?_, ?_, by omega, by omega, ?_, ?_, ?_, ?_⟩
  · refine ⟨by decide, rfl, ?_, rfl⟩
    intro p hp
    match p with
    | 0 => decide
    | 1 => decide
    | p + 2 => simp [matchingPennies] at hp; omega
  · refine ⟨rfl, ?_, hsum⟩
    intro i hi
    match i with
    | 0 => exact hhalf_ge
    | 1 => exact hhalf_ge
    | i + 2 => simp [matchingPennies, List.getD] at hi; omega
  · refine ⟨rfl, ?_, hsum⟩
    intro j hj
    match j with
    | 0 => exact hhalf_ge
    | 1 => exact hhalf_ge
    | j + 2 => simp [matchingPennies, List.getD] at hj; omega
  · intro i hi
    match i with
    | 0 => rw [hp00, hp0]; decide
    | 1 => rw [hp01, hp0]; decide
    | i + 2 => simp [matchingPennies, List.getD] at hi; omega
  · intro i hi _
    match i with
    | 0 => rw [hp00, hp0]
    | 1 => rw [hp01, hp0]
    | i + 2 => simp [matchingPennies, List.getD] at hi; omega
  · intro j hj
    match j with
    | 0 => rw [hp10, hp1]; decide
    | 1 => rw [hp11, hp1]; decide
    | j + 2 => simp [matchingPennies, List.getD] at hj; omega
  · intro j hj _
    match j with
    | 0 => rw [hp10, hp1]
    | 1 => rw [hp11, hp1]
    | j + 2 => simp [matchingPennies, List.getD] at hj; omega

theorem strengthen_mixedNash_to_pureNash_impossible :
    ∃ (G : Game) (x y : List Rat),
      Equilibrium (.mixedNash 2) G (.mixed x y) ∧
      (∀ prof, ¬ Equilibrium .pureNash G (.pure prof)) :=
  ⟨matchingPennies, [halfRat, halfRat], [halfRat, halfRat],
   matchingPennies_mixed_eq, matchingPennies_no_pureNash⟩

end Leanify.Games
