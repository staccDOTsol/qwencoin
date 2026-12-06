/-
Spec 04: Positions, Intensities, OpenTrick, Policies (k-of-n, k-of-k, decaying clock),
Conflicting Tricks, Information Sets, Enforceability (onchain vs offchain),
Finite Menu Requirement, and Proved Broken Traces (core Lean v4.36.0).
-/

import Sha256
import Core
import Channels

namespace Leanify.Games

open Sha256

/-! ## Parties, Witnesses, Menus, and Script Trees -/

abbrev Party := Nat

/-- A cryptographic witness / endorsement for a specific party, trick, and commitment digest. -/
structure Witness where
  party : Party
  trickId : Nat
  commitment : Digest
  sigTag : List UInt8
  deriving DecidableEq, Repr

/-- Whether an endorsement signature is non-empty and bound to `(party, trickId, commitment)`. -/
def Witness.validFor (w : Witness) (p : Party) (tid : Nat) (comm : Digest) : Bool :=
  (w.party == p) && (w.trickId == tid) && (w.commitment == comm) && (!w.sigTag.isEmpty)

/-- Enforceability tag (Spec 04):
    a punishment leaf not enforceable by the chain's script MUST be tagged `offchain`. -/
inductive Enforceability where
  | onchain
  | offchain
  deriving DecidableEq, Repr

/-- A concrete finite menu action that a contract permits parties to sign. -/
structure MenuAction where
  actionId : Nat
  label : String
  outputTag : List UInt8
  deriving DecidableEq, Repr

/-- A script tree committed behind a single hash (Spec 04: closed hand / off-path leaves). -/
structure ScriptTree where
  keyPath : List UInt8
  leaves : List (List UInt8)
  deriving DecidableEq, Repr

/-- Canonical encoding of a `ScriptTree` (includes ALL off-path leaves). -/
def encodeScriptTree (t : ScriptTree) : List UInt8 :=
  [0x51, 0x57, 0x54, 0x31] ++
  encodeBytes t.keyPath ++
  encodeU32 t.leaves.length ++
  t.leaves.flatMap encodeBytes

/-- SHA-256 commitment of a `ScriptTree`. -/
def scriptTreeHash (t : ScriptTree) : Digest :=
  sha256 (encodeScriptTree t)

/-! ## Policies: k-of-n, k-of-k, and Decaying Schedules (Clock = Nature Move) -/

/-- A decaying schedule stage: at or after `unlockHeight` (Nature's clock),
    threshold `k` applies. -/
structure DecayStage where
  unlockHeight : Nat
  threshold : Nat
  deriving DecidableEq, Repr

/-- Coalition policy kinds (Spec 04). -/
inductive PolicyKind where
  | kOfN (k : Nat) (parties : List Party)
  | kOfK (parties : List Party)
  | decaying (stages : List DecayStage) (parties : List Party)
  deriving DecidableEq, Repr

/-- Eligible parties for a `PolicyKind`. -/
def PolicyKind.parties : PolicyKind → List Party
  | .kOfN _ ps => ps
  | .kOfK ps => ps
  | .decaying _ ps => ps

/-- Active threshold at a given clock height (a move only Nature has).
    Returns `none` if no decaying stage has unlocked yet (only `Hold` is legal). -/
def PolicyKind.thresholdAt (pk : PolicyKind) (clockHeight : Nat) : Option Nat :=
  match pk with
  | .kOfN k _ => if k > 0 then some k else none
  | .kOfK ps => if ps.length > 0 then some ps.length else none
  | .decaying stages _ =>
      let unlocked := stages.filter (fun st => st.unlockHeight <= clockHeight)
      match unlocked with
      | [] => none
      | st :: rest =>
          let best := rest.foldl
            (fun acc cur => if cur.unlockHeight >= acc.unlockHeight then cur else acc) st
          if best.threshold > 0 then some best.threshold else none

/-- A contract `Policy` after bidding:
    names the coalition rule, finite menu, unrevealed tree commitment,
    onchain vs offchain enforceability, and the output (`utxoId`) it would consume. -/
structure Policy where
  trickId : Nat
  kind : PolicyKind
  menu : List MenuAction
  treeCommitment : Digest
  enforceability : Enforceability
  utxoId : Nat
  deriving DecidableEq, Repr

/-- Finite menu requirement (Spec 04):
    bare k-of-n without an explicit non-empty finite menu of enumerated actions is rejected. -/
def Policy.hasFiniteMenu (pol : Policy) : Prop :=
  pol.menu.length > 0

def Policy.hasFiniteMenuBool (pol : Policy) : Bool :=
  pol.menu.length > 0

theorem finite_menu_required_iff (pol : Policy) :
    pol.hasFiniteMenuBool = true ↔ pol.hasFiniteMenu := by
  simp [Policy.hasFiniteMenuBool, Policy.hasFiniteMenu]

theorem empty_menu_rejected (tid utxo : Nat) (pk : PolicyKind) (comm : Digest) (enf : Enforceability) :
    ¬ ({ trickId := tid, kind := pk, menu := [], treeCommitment := comm,
         enforceability := enf, utxoId := utxo } : Policy).hasFiniteMenu := by
  simp [Policy.hasFiniteMenu]

/-! ## Open Tricks and Endorsement Counting (Spec 04) -/

/-- Count valid distinct-party endorsements on a contract `Policy`
    from an endorsement map `Party -> Option Witness`. -/
def endorsementCount (pol : Policy) (endorsements : Party → Option Witness) : Nat :=
  (pol.kind.parties.eraseDups.filter fun p =>
    match endorsements p with
    | some w => w.validFor p pol.trickId pol.treeCommitment
    | none => false).length

/-- Predicate: party `p` has provided a valid endorsement for `pol`. -/
def hasValidEndorsement (pol : Policy) (endorsements : Party → Option Witness) (p : Party) : Prop :=
  ∃ w : Witness, endorsements p = some w ∧ w.validFor p pol.trickId pol.treeCommitment = true

/-- An `OpenTrick` is a contract with a finite menu, a current Nature clock height,
    an endorsement map `Party -> Option Witness`, and strictly fewer than `k` valid
    endorsements (`count < k`), plus the underlying equilibrium game and strategy. -/
structure OpenTrick where
  contract : Policy
  clockHeight : Nat
  activeK : Nat
  threshold_eq : contract.kind.thresholdAt clockHeight = some activeK
  finiteMenu : contract.hasFiniteMenu
  endorsements : Party → Option Witness
  open_lt : endorsementCount contract endorsements < activeK
  game : Game
  σ : Profile
  strength : Strength

/-- Resolution predicate for `done`:
    the clock unlocks threshold `k`, the contract has a finite menu, and at least `k`
    valid distinct-party witnesses satisfy the contract. -/
def resolvesContract (pol : Policy) (clockHeight : Nat) (endorsements : Party → Option Witness) : Prop :=
  pol.hasFiniteMenu ∧
  ∃ k, pol.kind.thresholdAt clockHeight = some k ∧
       k ≤ endorsementCount pol endorsements

/-! ## Position Certificate Metadata and `Position` Type (Spec 04, 05, 06) -/

/-- Metadata carried by every certified `Position`:
    `(channel, collapse, intensity, infoSet, enforceability)`. -/
structure PositionMeta where
  channel : Channel
  collapse : Collapse
  intensity : Intensity
  infoSet : InfoSetKind
  enforceability : Enforceability
  deriving DecidableEq, Repr

/-- A player's chosen intensity from a profile (convention: action 0 = Hold, 1 = Endorse, 2 = Exercise). -/
def profileIntensity (σ : Profile) (me : Nat) : Intensity :=
  match σ with
  | .pure actions =>
      match actions.getD me 0 with
      | 0 => .hold
      | 1 => .endorse
      | _ => .exercise
  | .mixed _ _ => .hold

/-- `Position` (Spec 04 + Spec 06):
    - `talk`: uncertified speech (not an act, not intent)
    - `live (G) (σ) (c) (h : myIntensity = Hold)`: normal certified act (keeps the card)
    - `closing (T : OpenTrick) (c)`: partially endorsed trick (`count < k`), still open
    - `done (G) (σ) (c) (w : Witness)`: option consumed / confirmed exercise.
    Every certified position carries `(channel, collapse, intensity)` via `PositionMeta`,
    with `channel.transport ≠ unspecified` for fully specified positions. -/
inductive Position where
  | talk
  | live (G : Game) (σ : Profile) (s : Strength) (c : Equilibrium s G σ)
         (me : Nat) (hHold : profileIntensity σ me = .hold)
         (pm : PositionMeta) (hInt : pm.intensity = .hold)
  | closing (T : OpenTrick) (c : Equilibrium T.strength T.game T.σ)
            (pm : PositionMeta) (hInt : pm.intensity = .endorse)
  | done (G : Game) (σ : Profile) (s : Strength) (c : Equilibrium s G σ)
         (pol : Policy) (clockHeight : Nat) (endorsements : Party → Option Witness)
         (hRes : resolvesContract pol clockHeight endorsements)
         (pm : PositionMeta) (hInt : pm.intensity = .exercise)

/-- Extract the intensity of a `Position` (`none` for `talk`). -/
def Position.intensityOf : Position → Option Intensity
  | .talk => none
  | .live _ _ _ _ _ _ pm _ => some pm.intensity
  | .closing _ _ pm _ => some pm.intensity
  | .done _ _ _ _ _ _ _ _ pm _ => some pm.intensity

/-- Extract the channel of a `Position` (`none` for `talk`). -/
def Position.channelOf : Position → Option Channel
  | .talk => none
  | .live _ _ _ _ _ _ pm _ => some pm.channel
  | .closing _ _ pm _ => some pm.channel
  | .done _ _ _ _ _ _ _ _ pm _ => some pm.channel

/-- Extract the identity collapse of a `Position` (`none` for `talk`). -/
def Position.collapseOf : Position → Option Collapse
  | .talk => none
  | .live _ _ _ _ _ _ pm _ => some pm.collapse
  | .closing _ _ pm _ => some pm.collapse
  | .done _ _ _ _ _ _ _ _ pm _ => some pm.collapse

/-! ## Conflicting Tricks (Spec 04) -/

/-- Two policies conflict if they consume the same output (`utxoId`) under distinct tricks. -/
def policiesConflict (p1 p2 : Policy) : Prop :=
  p1.utxoId = p2.utxoId ∧ p1.trickId ≠ p2.trickId

/-- A confirmed chain / referee ledger state tracking which output ID was spent by which trick ID.
    Each UTXO can be spent by at most one trick (`spentBy : Nat -> Option Nat`). -/
structure ChainReferee where
  spentBy : Nat → Option Nat

/-- Exercise of policy `pol` is accepted by referee `ref` if `pol.utxoId` records `some pol.trickId`. -/
def exercisedIn (ref : ChainReferee) (pol : Policy) : Prop :=
  ref.spentBy pol.utxoId = some pol.trickId

/-- Theorem (Spec 04): conflicting tricks consuming the same output cannot both be exercised. -/
theorem conflicting_tricks_cannot_both_be_exercised (ref : ChainReferee) (p1 p2 : Policy)
    (hconf : policiesConflict p1 p2)
    (h1 : exercisedIn ref p1) (h2 : exercisedIn ref p2) : False := by
  rcases hconf with ⟨hutxo, hne⟩
  unfold exercisedIn at h1 h2
  rw [hutxo] at h1
  rw [h1] at h2
  injection h2 with heq
  exact hne heq

/-! ## Decaying Policy and k-of-k Partnership Theorems (Spec 04) -/

/-- Theorem: under a decaying schedule, before Nature advances the clock to the first
    unlock height, no threshold is active (`thresholdAt = none`) and the contract CANNOT resolve. -/
theorem decaying_before_unlock_cannot_resolve
    (stages : List DecayStage) (parties : List Party)
    (pol : Policy) (hkind : pol.kind = .decaying stages parties)
    (clockHeight : Nat)
    (hLocked : ∀ st ∈ stages, clockHeight < st.unlockHeight)
    (endorsements : Party → Option Witness) :
    ¬ resolvesContract pol clockHeight endorsements := by
  rintro ⟨_, k, hk, _⟩
  rw [hkind] at hk
  simp only [PolicyKind.thresholdAt] at hk
  have hnil : stages.filter (fun st => decide (st.unlockHeight ≤ clockHeight)) = [] := by
    rw [List.filter_eq_nil_iff]
    intro st hmem
    have hlt := hLocked st hmem
    simp; omega
  rw [hnil] at hk
  cases hk

/-- Concrete decaying policy example from Spec 04: 2-of-3 until height 100, then 1-of-3. -/
def exampleDecayingPolicy : PolicyKind :=
  .decaying [⟨10, 2⟩, ⟨100, 1⟩] [0, 1, 2]

theorem decaying_schedule_transitions :
    exampleDecayingPolicy.thresholdAt 5 = none ∧
    exampleDecayingPolicy.thresholdAt 10 = some 2 ∧
    exampleDecayingPolicy.thresholdAt 99 = some 2 ∧
    exampleDecayingPolicy.thresholdAt 100 = some 1 := by
  decide

/-- Theorem: in a `k`-of-`k` partnership of 2 distinct parties `[p0, p1]`,
    a single endorsement leaves `endorsementCount <= 1 < 2`, so either partner can veto
    and neither endorsement resolves the trick alone. -/
theorem kOfK_pair_single_endorsement_cannot_resolve
    (p0 p1 : Party) (hne : p0 ≠ p1)
    (pol : Policy) (hkind : pol.kind = .kOfK [p0, p1])
    (clockHeight : Nat)
    (endorsements : Party → Option Witness)
    (hSilent : endorsements p1 = none) :
    ¬ resolvesContract pol clockHeight endorsements := by
  rintro ⟨_, k, hk, hge⟩
  rw [hkind] at hk
  simp [PolicyKind.thresholdAt] at hk
  subst hk
  unfold endorsementCount at hge
  rw [hkind] at hge
  simp only [PolicyKind.parties] at hge
  have hnd : [p0, p1].eraseDups = [p0, p1] := by
    have hne' : (p1 == p0) = false := beq_false_of_ne hne.symm
    simp [List.eraseDups, List.eraseDupsBy, List.eraseDupsBy.loop, hne']
  rw [hnd] at hge
  simp only [List.filter_cons, List.filter_nil, hSilent] at hge
  cases h0 : endorsements p0 with
  | none => simp [h0] at hge
  | some w =>
    rw [h0] at hge
    cases hv : w.validFor p0 pol.trickId pol.treeCommitment <;> simp [hv] at hge

/-! ## Proved Broken Traces (Spec 04) -/

/-- Broken trace 1 (Spec 04): silence (`endorsements p = none`) is NOT a signature / endorsement. -/
theorem silence_is_not_signature (pol : Policy) (endorsements : Party → Option Witness) (p : Party)
    (hSilent : endorsements p = none) :
    ¬ hasValidEndorsement pol endorsements p := by
  rintro ⟨w, hsome, _⟩
  rw [hSilent] at hsome
  cases hsome

/-- Broken trace 2 (Spec 04): a `Hold` (`Position.live`) is NOT a spend (`Position.done`). -/
theorem hold_is_not_spend
    {G1 G2 : Game} {σ1 σ2 : Profile} {s1 s2 : Strength}
    {c1 : Equilibrium s1 G1 σ1} {c2 : Equilibrium s2 G2 σ2}
    {me : Nat} {hHold : profileIntensity σ1 me = .hold}
    {pol : Policy} {clk : Nat} {ends : Party → Option Witness}
    {hRes : resolvesContract pol clk ends}
    {m1 m2 : PositionMeta} {h1 : m1.intensity = .hold} {h2 : m2.intensity = .exercise} :
    Position.live G1 σ1 s1 c1 me hHold m1 h1 ≠
    Position.done G2 σ2 s2 c2 pol clk ends hRes m2 h2 := by
  intro h
  cases h

theorem live_intensity_is_revocable_done_is_not
    {G1 G2 : Game} {σ1 σ2 : Profile} {s1 s2 : Strength}
    {c1 : Equilibrium s1 G1 σ1} {c2 : Equilibrium s2 G2 σ2}
    {me : Nat} {hHold : profileIntensity σ1 me = .hold}
    {pol : Policy} {clk : Nat} {ends : Party → Option Witness}
    {hRes : resolvesContract pol clk ends}
    {m1 m2 : PositionMeta} {h1 : m1.intensity = .hold} {h2 : m2.intensity = .exercise} :
    (Position.live G1 σ1 s1 c1 me hHold m1 h1).intensityOf = some .hold ∧
    (Position.done G2 σ2 s2 c2 pol clk ends hRes m2 h2).intensityOf = some .exercise ∧
    Intensity.hold.revocable = true ∧
    Intensity.exercise.revocable = false := by
  exact ⟨by simp [Position.intensityOf, h1], by simp [Position.intensityOf, h2], rfl, rfl⟩

/-- Broken trace 3 (Spec 04): dropping an off-path leaf changes the canonical script-tree
    encoding and changes the committed SHA-256 hash (a different game!). -/
theorem dropping_offpath_leaf_changes_tree_encoding (kp leaf : List UInt8) (rest : List (List UInt8)) :
    encodeScriptTree ⟨kp, leaf :: rest⟩ ≠ encodeScriptTree ⟨kp, rest⟩ := by
  intro h
  have hbl := congrArg List.length h
  simp [encodeScriptTree, encodeU32, writeBE32, encodeBytes] at hbl
  omega

/-- Concrete off-path leaf hash witness: dropping an off-path leaf changes `scriptTreeHash`
    (pure Lean SHA-256, proved by kernel `decide`). -/
def sampleTreeWithOffPath : ScriptTree :=
  { keyPath := [0x01, 0x02], leaves := [[0xaa, 0xbb], [0xcc, 0xdd]] }

def sampleTreeDroppedLeaf : ScriptTree :=
  { keyPath := [0x01, 0x02], leaves := [[0xaa, 0xbb]] }

set_option maxRecDepth 4096 in
theorem dropping_offpath_leaf_changes_sha256 :
    scriptTreeHash sampleTreeWithOffPath ≠ scriptTreeHash sampleTreeDroppedLeaf := by
  decide

/-- Broken trace 4 (Spec 04): dropping an off-path leaf from an `ExtensiveGame`
    changes `encodeExtensiveGame`. -/
theorem dropping_offpath_leaf_changes_extgame_encoding
    (n : Nat) (isets : List InfoSet) (root : ExtNode)
    (leaf : List UInt8) (rest : List (List UInt8)) :
    encodeExtensiveGame ⟨n, isets, root, leaf :: rest⟩ ≠
    encodeExtensiveGame ⟨n, isets, root, rest⟩ := by
  intro h
  have hlen := congrArg List.length h
  simp [encodeExtensiveGame, encodeU32, writeBE32, encodeBytes] at hlen
  omega

/-- Broken trace 5 (Spec 04): an `offchain` enforceability tag is distinct from `onchain`. -/
theorem offchain_ne_onchain : Enforceability.offchain ≠ Enforceability.onchain := by decide

end Leanify.Games
