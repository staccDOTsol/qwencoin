/-!
# BFT Quorum Intersection & Anti-Self-Verification Safety (Lean 4)

Pure Lean 4 standard-library machine-checked proof of multi-lab `>= 2/3`
Byzantine quorum intersection, non-conflicting verdict finalization,
concrete `(N = 3, f = 0)` tie-breaker and `(N = 4, f = 1)` BFT threshold
specializations, and anti-self-verification committee safety.

Verification scope:
- Pure Lean 4 core stdlib (zero Mathlib, zero external packages).
- Zero unproven placeholders, zero custom postulates, zero compiler-trusted shortcuts.
- Every headline theorem is audited with `#print axioms` at the end of this file.
-/

namespace BFTQuorumSafety

/-! ## Section 1: Exact Finite-List Set Operations & Pigeonhole Combinatorics -/

/-- Decidable list intersection preserving elements of `xs` that appear in `ys`. -/
def listInter {α : Type _} [DecidableEq α] (xs ys : List α) : List α :=
  xs.filter (fun x => decide (x ∈ ys))

/-- Decidable list difference preserving elements of `xs` absent from `ys`. -/
def listDiff {α : Type _} [DecidableEq α] (xs ys : List α) : List α :=
  xs.filter (fun x => !decide (x ∈ ys))

/-- Remove a single occurrence of `a` from a list, used for elementary
    constructive pigeonhole induction without external library assumptions. -/
def removeOne {α : Type _} [DecidableEq α] (a : α) : List α → List α
  | [] => []
  | y :: ys => if y = a then ys else y :: removeOne a ys

scoped infixl:70 " ∩ " => listInter
scoped infixl:70 " \\ " => listDiff

theorem mem_listInter {α : Type _} [DecidableEq α] {x : α} {xs ys : List α} :
    x ∈ (xs ∩ ys) ↔ x ∈ xs ∧ x ∈ ys := by
  simp [listInter, List.mem_filter]

theorem mem_listDiff {α : Type _} [DecidableEq α] {x : α} {xs ys : List α} :
    x ∈ (xs \ ys) ↔ x ∈ xs ∧ x ∉ ys := by
  simp [listDiff, List.mem_filter]

theorem listInter_subset_left {α : Type _} [DecidableEq α] (xs ys : List α) :
    (xs ∩ ys) ⊆ xs := by
  intro x hx
  exact (mem_listInter.mp hx).1

theorem listInter_subset_right {α : Type _} [DecidableEq α] (xs ys : List α) :
    (xs ∩ ys) ⊆ ys := by
  intro x hx
  exact (mem_listInter.mp hx).2

theorem listDiff_subset_left {α : Type _} [DecidableEq α] (xs ys : List α) :
    (xs \ ys) ⊆ xs := by
  intro x hx
  exact (mem_listDiff.mp hx).1

theorem nodup_filter {α : Type _} (p : α → Bool) :
    ∀ {xs : List α}, xs.Nodup → (xs.filter p).Nodup
  | [], _ => List.Pairwise.nil
  | a :: tl, hnd => by
    cases hnd with
    | cons hne htl =>
      simp only [List.filter_cons]
      cases hp : p a with
      | false =>
        exact nodup_filter p htl
      | true =>
        refine List.Pairwise.cons ?_ (nodup_filter p htl)
        intro b hb
        exact hne b (List.mem_filter.mp hb).1

theorem nodup_listInter {α : Type _} [DecidableEq α] {xs ys : List α}
    (h : xs.Nodup) : (xs ∩ ys).Nodup :=
  nodup_filter (fun x => decide (x ∈ ys)) h

theorem nodup_listDiff {α : Type _} [DecidableEq α] {xs ys : List α}
    (h : xs.Nodup) : (xs \ ys).Nodup :=
  nodup_filter (fun x => !decide (x ∈ ys)) h

theorem nodup_append_of_disjoint {α : Type _} :
    ∀ {xs ys : List α}, xs.Nodup → ys.Nodup → (∀ x ∈ xs, x ∉ ys) → (xs ++ ys).Nodup
  | [], _, _, hys, _ => hys
  | a :: tl, ys, hxs, hys, hdisj => by
    cases hxs with
    | cons hne htl =>
      refine List.Pairwise.cons ?_ ?_
      · intro b hb
        rcases List.mem_append.mp hb with hb_tl | hb_ys
        · exact hne b hb_tl
        · intro heq
          subst heq
          exact hdisj a (List.Mem.head tl) hb_ys
      · exact nodup_append_of_disjoint htl hys (fun x hx => hdisj x (List.Mem.tail a hx))

/-- Exact partition conservation: filtering by `p` and `!p` preserves total length. -/
theorem length_filter_add_length_filter_not {α : Type _} (p : α → Bool) :
    ∀ (xs : List α), (xs.filter p).length + (xs.filter (fun x => !p x)).length = xs.length
  | [] => rfl
  | a :: tl => by
    have ih := length_filter_add_length_filter_not p tl
    simp only [List.filter_cons, List.length_cons]
    cases p a <;> simp <;> omega

theorem length_inter_add_diff {α : Type _} [DecidableEq α] (xs ys : List α) :
    (xs ∩ ys).length + (xs \ ys).length = xs.length :=
  length_filter_add_length_filter_not (fun x => decide (x ∈ ys)) xs

theorem length_removeOne_of_mem {α : Type _} [DecidableEq α] {a : α} :
    ∀ {ys : List α}, a ∈ ys → (removeOne a ys).length + 1 = ys.length
  | [], h => nomatch h
  | y :: tl, h => by
    unfold removeOne
    by_cases hy : y = a
    · simp [hy]
    · simp only [hy, ↓reduceIte, List.length_cons]
      have htl : a ∈ tl := by
        cases h with
        | head => exact absurd rfl hy
        | tail _ hm => exact hm
      have ih := length_removeOne_of_mem htl
      omega

theorem mem_removeOne_of_ne {α : Type _} [DecidableEq α] {a x : α} :
    ∀ {ys : List α}, x ∈ ys → x ≠ a → x ∈ removeOne a ys
  | [], hx, _ => nomatch hx
  | y :: tl, hx, hne => by
    unfold removeOne
    by_cases hy : y = a
    · simp only [hy, ↓reduceIte]
      cases hx with
      | head => exact absurd hy hne
      | tail _ hm => exact hm
    · simp only [hy, ↓reduceIte]
      cases hx with
      | head => exact List.Mem.head _
      | tail _ hm => exact List.Mem.tail y (mem_removeOne_of_ne hm hne)

/-- Finite pigeonhole cardinality bound: a duplicate-free list contained in `ys`
    cannot exceed `ys.length`. -/
theorem nodup_length_le_of_subset {α : Type _} [DecidableEq α] :
    ∀ {xs ys : List α}, xs.Nodup → xs ⊆ ys → xs.length ≤ ys.length
  | [], _, _, _ => Nat.zero_le _
  | a :: tl, ys, hnd, hsub => by
    cases hnd with
    | cons hne htl =>
      have ha_mem : a ∈ ys := hsub (List.Mem.head tl)
      have htl_sub : tl ⊆ removeOne a ys := by
        intro x hx
        have hx_ne : x ≠ a := fun heq => hne x hx heq.symm
        exact mem_removeOne_of_ne (hsub (List.Mem.tail a hx)) hx_ne
      have ih := nodup_length_le_of_subset htl htl_sub
      have hlen := length_removeOne_of_mem ha_mem
      simp only [List.length_cons]
      omega

/-- Symmetry of intersection cardinality for duplicate-free lists. -/
theorem nodup_inter_length_comm {α : Type _} [DecidableEq α] {xs ys : List α}
    (hxs : xs.Nodup) (hys : ys.Nodup) :
    (xs ∩ ys).length = (ys ∩ xs).length := by
  have h1 : (xs ∩ ys).length ≤ (ys ∩ xs).length := by
    apply nodup_length_le_of_subset (nodup_listInter hxs)
    intro x hx
    have ⟨h1, h2⟩ := mem_listInter.mp hx
    exact mem_listInter.mpr ⟨h2, h1⟩
  have h2 : (ys ∩ xs).length ≤ (xs ∩ ys).length := by
    apply nodup_length_le_of_subset (nodup_listInter hys)
    intro x hx
    have ⟨h1, h2⟩ := mem_listInter.mp hx
    exact mem_listInter.mpr ⟨h2, h1⟩
  omega

/-- Exact finite inclusion-exclusion inequality for duplicate-free subsets of `U`. -/
theorem nodup_inter_length_ge {α : Type _} [DecidableEq α] {U Q1 Q2 : List α}
    (hQ1_nd : Q1.Nodup) (hQ2_nd : Q2.Nodup)
    (hQ1_sub : Q1 ⊆ U) (hQ2_sub : Q2 ⊆ U) :
    Q1.length + Q2.length ≤ U.length + (Q1 ∩ Q2).length := by
  have hUnion_nd : (Q1 ++ (Q2 \ Q1)).Nodup := by
    apply nodup_append_of_disjoint hQ1_nd (nodup_listDiff hQ2_nd)
    intro x hx hdiff
    exact (mem_listDiff.mp hdiff).2 hx
  have hUnion_sub : (Q1 ++ (Q2 \ Q1)) ⊆ U := by
    intro x hx
    rcases List.mem_append.mp hx with h1 | h2
    · exact hQ1_sub h1
    · exact hQ2_sub (listDiff_subset_left Q2 Q1 h2)
  have hUnion_le : (Q1 ++ (Q2 \ Q1)).length ≤ U.length :=
    nodup_length_le_of_subset hUnion_nd hUnion_sub
  have hApp : (Q1 ++ (Q2 \ Q1)).length = Q1.length + (Q2 \ Q1).length :=
    List.length_append
  have hPart : (Q2 ∩ Q1).length + (Q2 \ Q1).length = Q2.length :=
    length_inter_add_diff Q2 Q1
  have hComm : (Q1 ∩ Q2).length = (Q2 ∩ Q1).length :=
    nodup_inter_length_comm hQ1_nd hQ2_nd
  omega

/-- Constructive strict pigeonhole extraction: if a duplicate-free list `xs` is
    strictly larger than `ys`, then there exists an explicit witness `x ∈ xs` with `x ∉ ys`. -/
theorem exists_mem_not_mem_of_lt_length {α : Type _} [DecidableEq α]
    {xs ys : List α} (hnd : xs.Nodup) (hlt : ys.length < xs.length) :
    ∃ x, x ∈ xs ∧ x ∉ ys := by
  cases h : (xs \ ys) with
  | nil =>
    have hsub : xs ⊆ ys := by
      intro x hx
      by_cases hxy : x ∈ ys
      · exact hxy
      · have hmem : x ∈ (xs \ ys) := mem_listDiff.mpr ⟨hx, hxy⟩
        rw [h] at hmem
        cases hmem
    have hle := nodup_length_le_of_subset hnd hsub
    omega
  | cons x rest =>
    have hmem : x ∈ (xs \ ys) := by
      rw [h]
      exact List.Mem.head rest
    exact ⟨x, mem_listDiff.mp hmem⟩


/-! ## Section 2: Headline Theorem 1 — Quorum Intersection Pigeonhole -/

/-- Exact integer `>= 2/3` quorum threshold (`3 * agreeing >= 2 * total`). -/
def reachesQuorum (agreeing total : Nat) : Prop :=
  3 * agreeing ≥ 2 * total

/-- **Headline Theorem 1 (`quorum_intersection_pigeonhole`)**:
    Over a finite committee `U` of size `N`, any two duplicate-free `>= 2/3` quorums
    `Q1 ⊆ U` and `Q2 ⊆ U` (`3 * Q1.length >= 2 * N` and `3 * Q2.length >= 2 * N`)
    must intersect in at least `N / 3` peers (`3 * (Q1 ∩ Q2).length >= N`). -/
theorem quorum_intersection_pigeonhole {α : Type _} [DecidableEq α]
    (U Q1 Q2 : List α) (N : Nat)
    (hN : U.length = N)
    (hQ1_nd : Q1.Nodup) (hQ2_nd : Q2.Nodup)
    (hQ1_sub : Q1 ⊆ U) (hQ2_sub : Q2 ⊆ U)
    (hQ1_quorum : 3 * Q1.length ≥ 2 * N)
    (hQ2_quorum : 3 * Q2.length ≥ 2 * N) :
    3 * (Q1 ∩ Q2).length ≥ N := by
  have hIE := nodup_inter_length_ge hQ1_nd hQ2_nd hQ1_sub hQ2_sub
  omega


/-! ## Section 3: Headline Theorem 2 — Honest Peer in Quorum Intersection -/

/-- **Headline Theorem 2 (`quorum_intersection_has_honest_peer`)**:
    If the Byzantine subset `B ⊆ U` satisfies the strict `< 1/3` fault bound
    (`3 * B.length < N`), then the intersection `Q1 ∩ Q2` is strictly larger than `B`
    and constructively contains at least one honest peer `h ∈ Q1 ∧ h ∈ Q2 ∧ h ∉ B`. -/
theorem quorum_intersection_has_honest_peer {α : Type _} [DecidableEq α]
    (U Q1 Q2 B : List α) (N : Nat)
    (hN : U.length = N)
    (hQ1_nd : Q1.Nodup) (hQ2_nd : Q2.Nodup)
    (hQ1_sub : Q1 ⊆ U) (hQ2_sub : Q2 ⊆ U)
    (_hB_sub : B ⊆ U)
    (hQ1_quorum : 3 * Q1.length ≥ 2 * N)
    (hQ2_quorum : 3 * Q2.length ≥ 2 * N)
    (hByz : 3 * B.length < N) :
    (Q1 ∩ Q2).length > B.length ∧ ∃ h, h ∈ Q1 ∧ h ∈ Q2 ∧ h ∉ B := by
  have hInterGe : 3 * (Q1 ∩ Q2).length ≥ N :=
    quorum_intersection_pigeonhole U Q1 Q2 N hN hQ1_nd hQ2_nd hQ1_sub hQ2_sub
      hQ1_quorum hQ2_quorum
  have hGt : (Q1 ∩ Q2).length > B.length := by omega
  have ⟨h, hInInter, hNotB⟩ :=
    exists_mem_not_mem_of_lt_length (nodup_listInter hQ1_nd) hGt
  have ⟨hIn1, hIn2⟩ := mem_listInter.mp hInInter
  exact ⟨hGt, h, hIn1, hIn2, hNotB⟩


/-! ## Section 4: Headline Theorem 3 — No Conflicting Finalization -/

/-- Re-execution verification verdict in multi-lab consensus. -/
inductive Verdict where
  | MATCH
  | MISMATCH
  deriving DecidableEq, Repr

/-- Honest non-equivocation invariant: peers outside the Byzantine set `B`
    never vote for two distinct verdicts in the same execution. -/
def HonestNoEquivocation {Peer V : Type _} (B : List Peer) (voted : Peer → V → Prop) : Prop :=
  ∀ p v1 v2, p ∉ B → voted p v1 → voted p v2 → v1 = v2

/-- Existence of a duplicate-free `>= 2/3` quorum over committee `U` voting for verdict `v`. -/
def HasQuorum {Peer V : Type _} (U : List Peer) (voted : Peer → V → Prop) (v : V) : Prop :=
  ∃ Q : List Peer, Q.Nodup ∧ Q ⊆ U ∧ (∀ p ∈ Q, voted p v) ∧ reachesQuorum Q.length U.length

/-- General BFT safety for any two distinct verdicts `v1 ≠ v2`. -/
theorem no_conflicting_verdicts {Peer V : Type _} [DecidableEq Peer]
    (U B : List Peer) (voted : Peer → V → Prop) (v1 v2 : V)
    (hne : v1 ≠ v2)
    (hB_sub : B ⊆ U)
    (hByz : 3 * B.length < U.length)
    (hHonest : HonestNoEquivocation B voted) :
    ¬ (HasQuorum U voted v1 ∧ HasQuorum U voted v2) := by
  rintro ⟨⟨Q1, hQ1_nd, hQ1_sub, hQ1_v, hQ1_q⟩, ⟨Q2, hQ2_nd, hQ2_sub, hQ2_v, hQ2_q⟩⟩
  have ⟨_, h, hIn1, hIn2, hNotB⟩ :=
    quorum_intersection_has_honest_peer U Q1 Q2 B U.length rfl
      hQ1_nd hQ2_nd hQ1_sub hQ2_sub hB_sub hQ1_q hQ2_q hByz
  have hv1 : voted h v1 := hQ1_v h hIn1
  have hv2 : voted h v2 := hQ2_v h hIn2
  exact hne (hHonest h v1 v2 hNotB hv1 hv2)

/-- **Headline Theorem 3 (`no_conflicting_finalization`)**:
    Under `< 1/3` Byzantine faults and honest non-equivocation, no execution can
    simultaneously reach a `>= 2/3` quorum on `MATCH` and a `>= 2/3` quorum on `MISMATCH`. -/
theorem no_conflicting_finalization {Peer : Type _} [DecidableEq Peer]
    (U B : List Peer) (voted : Peer → Verdict → Prop)
    (hB_sub : B ⊆ U)
    (hByz : 3 * B.length < U.length)
    (hHonest : HonestNoEquivocation B voted) :
    ¬ (HasQuorum U voted Verdict.MATCH ∧ HasQuorum U voted Verdict.MISMATCH) :=
  no_conflicting_verdicts U B voted Verdict.MATCH Verdict.MISMATCH
    (by intro h; cases h) hB_sub hByz hHonest


/-! ## Section 5: Headline Theorem 4 — Concrete `(N = 3, f = 0)` & `(N = 4, f = 1)` Safety -/

theorem threshold_n3_iff (agreeing : Nat) :
    reachesQuorum agreeing 3 ↔ agreeing ≥ 2 := by
  unfold reachesQuorum
  omega

theorem threshold_n4_iff (agreeing : Nat) :
    reachesQuorum agreeing 4 ↔ agreeing ≥ 3 := by
  unfold reachesQuorum
  omega

/-- Bonus overlap specialization: in an `N = 4` committee, any two 3-of-4 quorums
    share at least `2` peers (strictly exceeding `f = 1` Byzantine peer). -/
theorem bft_n4_f1_quorum_overlap {Peer : Type _} [DecidableEq Peer]
    (U Q1 Q2 : List Peer)
    (hU : U.length = 4)
    (hQ1_nd : Q1.Nodup) (hQ2_nd : Q2.Nodup)
    (hQ1_sub : Q1 ⊆ U) (hQ2_sub : Q2 ⊆ U)
    (hQ1_len : Q1.length ≥ 3) (hQ2_len : Q2.length ≥ 3) :
    (Q1 ∩ Q2).length ≥ 2 := by
  have h := quorum_intersection_pigeonhole U Q1 Q2 4 hU hQ1_nd hQ2_nd hQ1_sub hQ2_sub
    ((threshold_n4_iff Q1.length).mpr hQ1_len)
    ((threshold_n4_iff Q2.length).mpr hQ2_len)
  omega

/-- **Headline Theorem 4 (`three_peer_tiebreaker_safety`)**:
    Specializes exact integer threshold `3 * agreeing >= 2 * total` cleanly to:
    1. `N = 3, f = 0` (`>= 2/3` = `2` votes, `3 * 0 < 3`): no conflicting `MATCH`/`MISMATCH`
       finalization when a 3rd tie-breaker peer joins an honest panel.
    2. `N = 4, f = 1` (`>= 2/3` = `3` votes, `3 * 1 < 4`): no conflicting `MATCH`/`MISMATCH`
       finalization even with up to `f = 1` Byzantine peer in the 4-peer committee. -/
theorem three_peer_tiebreaker_safety {Peer : Type _} [DecidableEq Peer] :
    ((∀ agreeing, reachesQuorum agreeing 3 ↔ agreeing ≥ 2) ∧
     (∀ agreeing, reachesQuorum agreeing 4 ↔ agreeing ≥ 3) ∧
     (3 * 0 < 3 ∧ 3 * 1 < 4)) ∧
    (∀ (U : List Peer) (voted : Peer → Verdict → Prop),
      U.length = 3 →
      HonestNoEquivocation ([] : List Peer) voted →
      ¬ ((∃ Q1, Q1.Nodup ∧ Q1 ⊆ U ∧ (∀ p ∈ Q1, voted p Verdict.MATCH) ∧ Q1.length ≥ 2) ∧
         (∃ Q2, Q2.Nodup ∧ Q2 ⊆ U ∧ (∀ p ∈ Q2, voted p Verdict.MISMATCH) ∧ Q2.length ≥ 2))) ∧
    (∀ (U B : List Peer) (voted : Peer → Verdict → Prop),
      U.length = 4 →
      B ⊆ U →
      B.length ≤ 1 →
      HonestNoEquivocation B voted →
      ¬ ((∃ Q1, Q1.Nodup ∧ Q1 ⊆ U ∧ (∀ p ∈ Q1, voted p Verdict.MATCH) ∧ Q1.length ≥ 3) ∧
         (∃ Q2, Q2.Nodup ∧ Q2 ⊆ U ∧ (∀ p ∈ Q2, voted p Verdict.MISMATCH) ∧ Q2.length ≥ 3))) := by
  refine ⟨⟨threshold_n3_iff, threshold_n4_iff, by omega, by omega⟩, ?_, ?_⟩
  · -- Case N = 3, f = 0 (>= 2/3 = 2 votes)
    intro U voted hU hHonest ⟨⟨Q1, hQ1_nd, hQ1_sub, hQ1_v, hQ1_len⟩,
                             ⟨Q2, hQ2_nd, hQ2_sub, hQ2_v, hQ2_len⟩⟩
    have hB_sub : ([] : List Peer) ⊆ U := fun _ h => nomatch h
    have hByz : 3 * ([] : List Peer).length < U.length := by
      show 3 * 0 < U.length
      omega
    have hq1 : HasQuorum U voted Verdict.MATCH :=
      ⟨Q1, hQ1_nd, hQ1_sub, hQ1_v, by rw [hU]; exact (threshold_n3_iff Q1.length).mpr hQ1_len⟩
    have hq2 : HasQuorum U voted Verdict.MISMATCH :=
      ⟨Q2, hQ2_nd, hQ2_sub, hQ2_v, by rw [hU]; exact (threshold_n3_iff Q2.length).mpr hQ2_len⟩
    exact no_conflicting_finalization U [] voted hB_sub hByz hHonest ⟨hq1, hq2⟩
  · -- Case N = 4, f = 1 (>= 2/3 = 3 votes, 3 * 1 < 4)
    intro U B voted hU hB_sub hB_len hHonest ⟨⟨Q1, hQ1_nd, hQ1_sub, hQ1_v, hQ1_len⟩,
                                              ⟨Q2, hQ2_nd, hQ2_sub, hQ2_v, hQ2_len⟩⟩
    have hByz : 3 * B.length < U.length := by omega
    have hq1 : HasQuorum U voted Verdict.MATCH :=
      ⟨Q1, hQ1_nd, hQ1_sub, hQ1_v, by rw [hU]; exact (threshold_n4_iff Q1.length).mpr hQ1_len⟩
    have hq2 : HasQuorum U voted Verdict.MISMATCH :=
      ⟨Q2, hQ2_nd, hQ2_sub, hQ2_v, by rw [hU]; exact (threshold_n4_iff Q2.length).mpr hQ2_len⟩
    exact no_conflicting_finalization U B voted hB_sub hByz hHonest ⟨hq1, hq2⟩


/-! ## Section 6: Headline Theorem 5 — Anti-Self-Verification Safety -/

/-- A consensus peer advertising its identity and pinned model fingerprint hash. -/
structure VerifierPeer (PeerId Hash : Type _) where
  peerId : PeerId
  modelHash : Hash
  deriving DecidableEq, Repr

/-- An inference job pinned to an advertised canonical model fingerprint hash. -/
structure InferenceJob (Hash : Type _) where
  jobId : Nat
  modelHash : Hash
  deriving DecidableEq, Repr

/-- Exact vote contribution of peer `p` inside a vote/committee list `Q`. -/
def voteContribution {α : Type _} [DecidableEq α] (p : α) (Q : List α) : Nat :=
  Q.countP (fun v => decide (v = p))

/-- Exact vote contribution of all entries sharing `pid` inside a peer list `Q`. -/
def peerIdVoteContribution {PeerId Hash : Type _} [DecidableEq PeerId]
    (pid : PeerId) (Q : List (VerifierPeer PeerId Hash)) : Nat :=
  Q.countP (fun v => decide (v.peerId = pid))

theorem voteContribution_eq_zero_of_not_mem {α : Type _} [DecidableEq α] {p : α}
    {xs : List α} (hnot : p ∉ xs) : voteContribution p xs = 0 := by
  simp only [voteContribution, List.countP_eq_zero, decide_eq_true_eq]
  intro a ha heq
  exact hnot (heq ▸ ha)

theorem voteContribution_le_one_of_nodup {α : Type _} [DecidableEq α] (p : α) :
    ∀ {xs : List α}, xs.Nodup → voteContribution p xs ≤ 1
  | [], _ => Nat.zero_le 1
  | a :: tl, hnd => by
    cases hnd with
    | cons hne htl =>
      unfold voteContribution
      simp only [List.countP_cons]
      by_cases hap : a = p
      · subst hap
        have hp_not : a ∉ tl := fun hm => hne a hm rfl
        have hz : tl.countP (fun v => decide (v = a)) = 0 :=
          voteContribution_eq_zero_of_not_mem hp_not
        simp [hz]
      · have ih : tl.countP (fun v => decide (v = p)) ≤ 1 :=
          voteContribution_le_one_of_nodup p htl
        simp [hap, ih]

theorem filter_ne_eq_self_of_not_mem {α : Type _} [DecidableEq α] {p : α}
    {xs : List α} (hnot : p ∉ xs) : xs.filter (fun v => decide (v ≠ p)) = xs := by
  simp only [List.filter_eq_self, decide_eq_true_eq]
  intro a ha heq
  exact hnot (heq ▸ ha)

theorem peerIdVoteContribution_eq_zero_of_all_ne {PeerId Hash : Type _} [DecidableEq PeerId]
    {pid : PeerId} {xs : List (VerifierPeer PeerId Hash)}
    (hall : ∀ v ∈ xs, v.peerId ≠ pid) : peerIdVoteContribution pid xs = 0 := by
  simp only [peerIdVoteContribution, List.countP_eq_zero, decide_eq_true_eq]
  intro a ha
  exact hall a ha

/-- **Headline Theorem 5 (`anti_self_verification_safety`)**:
    If the committee admission rule enforces:
      (i)   `worker ∉ verifiers` (anti-self-verification exclusion),
      (ii)  `verifiers.Nodup` (distinct verifiers, no duplicate vote stuffing), and
      (iii) `∀ v ∈ verifiers, v.modelHash = job.modelHash` (same-as-advertised model pinning),
    then for any duplicate-free verification quorum `Q ⊆ verifiers`:
      1. `worker ∉ Q` and `worker` contributes exactly `0` votes to `Q` and `verifiers`;
      2. Every verifier contributes at most `1` vote to `verifiers` and `Q`;
      3. Every verifier vote `v ∈ Q` is guaranteed same-as-advertised (`v.modelHash = job.modelHash`);
      4. Filtering out `worker` leaves the verification quorum count identically unchanged. -/
theorem anti_self_verification_safety {PeerId Hash : Type _}
    [DecidableEq PeerId] [DecidableEq Hash]
    (worker : VerifierPeer PeerId Hash)
    (job : InferenceJob Hash)
    (verifiers Q : List (VerifierPeer PeerId Hash))
    (hWorkerOut : worker ∉ verifiers)
    (hVerNodup : verifiers.Nodup)
    (hSameModel : ∀ v ∈ verifiers, v.modelHash = job.modelHash)
    (hQ_sub : Q ⊆ verifiers)
    (hQ_nd : Q.Nodup) :
    (worker ∉ Q ∧ voteContribution worker Q = 0 ∧ voteContribution worker verifiers = 0) ∧
    (∀ v, voteContribution v verifiers ≤ 1 ∧ voteContribution v Q ≤ 1) ∧
    (∀ v ∈ Q, v.modelHash = job.modelHash) ∧
    (Q.filter (fun v => decide (v ≠ worker))).length = Q.length := by
  have hWorkerNotQ : worker ∉ Q := fun hInQ => hWorkerOut (hQ_sub hInQ)
  refine ⟨⟨hWorkerNotQ,
           voteContribution_eq_zero_of_not_mem hWorkerNotQ,
           voteContribution_eq_zero_of_not_mem hWorkerOut⟩,
          ?_, ?_, ?_⟩
  · intro v
    exact ⟨voteContribution_le_one_of_nodup v hVerNodup,
           voteContribution_le_one_of_nodup v hQ_nd⟩
  · intro v hv
    exact hSameModel v (hQ_sub hv)
  · rw [filter_ne_eq_self_of_not_mem hWorkerNotQ]

/-- Identity-strengthened anti-self-verification safety: excluding `worker.peerId` from
    `verifiers` prevents even a model-hash-spoofed entry bearing `worker.peerId` from
    contributing any votes to any verification quorum `Q ⊆ verifiers`. -/
theorem anti_self_verification_by_peer_id {PeerId Hash : Type _}
    [DecidableEq PeerId] [DecidableEq Hash]
    (worker : VerifierPeer PeerId Hash)
    (job : InferenceJob Hash)
    (verifiers Q : List (VerifierPeer PeerId Hash))
    (hWorkerIdOut : ∀ v ∈ verifiers, v.peerId ≠ worker.peerId)
    (hVerNodup : verifiers.Nodup)
    (hSameModel : ∀ v ∈ verifiers, v.modelHash = job.modelHash)
    (hQ_sub : Q ⊆ verifiers)
    (hQ_nd : Q.Nodup) :
    peerIdVoteContribution worker.peerId Q = 0 ∧
    voteContribution worker Q = 0 ∧
    (∀ v ∈ Q, v.modelHash = job.modelHash) := by
  have hWorkerOut : worker ∉ verifiers := fun hIn => hWorkerIdOut worker hIn rfl
  have hBase := anti_self_verification_safety worker job verifiers Q
    hWorkerOut hVerNodup hSameModel hQ_sub hQ_nd
  have hQ_ne : ∀ v ∈ Q, v.peerId ≠ worker.peerId := fun v hv => hWorkerIdOut v (hQ_sub hv)
  exact ⟨peerIdVoteContribution_eq_zero_of_all_ne hQ_ne, hBase.1.2.1, hBase.2.2.1⟩

/-- Combined end-to-end multi-lab verification committee safety:
    a valid anti-self-verification committee with `< 1/3` Byzantine verifiers simultaneously
    guarantees `0` worker votes, same-as-advertised model matching on every quorum vote,
    and impossibility of conflicting `MATCH` / `MISMATCH` finalization. -/
theorem multi_lab_verification_safety {PeerId Hash : Type _}
    [DecidableEq PeerId] [DecidableEq Hash]
    (worker : VerifierPeer PeerId Hash)
    (job : InferenceJob Hash)
    (verifiers B : List (VerifierPeer PeerId Hash))
    (voted : VerifierPeer PeerId Hash → Verdict → Prop)
    (hWorkerOut : worker ∉ verifiers)
    (hVerNodup : verifiers.Nodup)
    (hSameModel : ∀ v ∈ verifiers, v.modelHash = job.modelHash)
    (hB_sub : B ⊆ verifiers)
    (hByz : 3 * B.length < verifiers.length)
    (hHonest : HonestNoEquivocation B voted) :
    (∀ Q, Q ⊆ verifiers → Q.Nodup →
      voteContribution worker Q = 0 ∧ (∀ v ∈ Q, v.modelHash = job.modelHash)) ∧
    ¬ (HasQuorum verifiers voted Verdict.MATCH ∧ HasQuorum verifiers voted Verdict.MISMATCH) := by
  refine ⟨?_, no_conflicting_finalization verifiers B voted hB_sub hByz hHonest⟩
  intro Q hQ_sub hQ_nd
  have h := anti_self_verification_safety worker job verifiers Q
    hWorkerOut hVerNodup hSameModel hQ_sub hQ_nd
  exact ⟨h.1.2.1, h.2.2.1⟩

/-! ## Section 7: Non-Vacuity Concrete Witnesses (Pure Kernel Proofs) -/

/-- Non-vacuity witness for `N = 4, f = 1`: committee `[1, 2, 3, 4]`, Byzantine `[4]`,
    and two 3-of-4 quorums `[1, 2, 3]` and `[2, 3, 4]` satisfy every hypothesis of
    `quorum_intersection_has_honest_peer`. -/
example :
    ([1, 2, 3] ∩ [2, 3, 4]).length > ([4] : List Nat).length ∧
    ∃ h, h ∈ ([1, 2, 3] : List Nat) ∧ h ∈ ([2, 3, 4] : List Nat) ∧ h ∉ ([4] : List Nat) :=
  quorum_intersection_has_honest_peer
    [1, 2, 3, 4] [1, 2, 3] [2, 3, 4] [4] 4
    rfl
    (by decide) (by decide)
    (by intro x hx; simp at hx ⊢; rcases hx with rfl | rfl | rfl <;> simp)
    (by intro x hx; simp at hx ⊢; rcases hx with rfl | rfl | rfl <;> simp)
    (by intro x hx; simp at hx ⊢; subst hx; simp)
    (by decide) (by decide) (by decide)

/-- Non-vacuity witness for `anti_self_verification_safety`: worker `0` excluded from
    3 distinct same-model verifiers `[1, 2, 3]` pinned to `modelHash = 42`. -/
example :
    let worker : VerifierPeer Nat Nat := ⟨0, 42⟩
    let v1 : VerifierPeer Nat Nat := ⟨1, 42⟩
    let v2 : VerifierPeer Nat Nat := ⟨2, 42⟩
    let job : InferenceJob Nat := ⟨7, 42⟩
    let Q := [v1, v2]
    voteContribution worker Q = 0 ∧ (∀ v ∈ Q, v.modelHash = job.modelHash) := by
  intro worker v1 v2 job Q
  let v3 : VerifierPeer Nat Nat := ⟨3, 42⟩
  let verifiers := [v1, v2, v3]
  have h := anti_self_verification_safety worker job verifiers Q
    (by decide)
    (by decide)
    (by intro v hv; simp [verifiers, v1, v2, v3] at hv; rcases hv with rfl | rfl | rfl <;> rfl)
    (by intro v hv; simp [Q, verifiers] at hv ⊢; rcases hv with rfl | rfl <;> simp)
    (by decide)
  exact ⟨h.1.2.1, h.2.2.1⟩

end BFTQuorumSafety

/-! ## Section 8: Machine-Checked Axiom Audits (`#print axioms`) -/

#print axioms BFTQuorumSafety.quorum_intersection_pigeonhole
#print axioms BFTQuorumSafety.quorum_intersection_has_honest_peer
#print axioms BFTQuorumSafety.no_conflicting_finalization
#print axioms BFTQuorumSafety.three_peer_tiebreaker_safety
#print axioms BFTQuorumSafety.bft_n4_f1_quorum_overlap
#print axioms BFTQuorumSafety.anti_self_verification_safety
#print axioms BFTQuorumSafety.anti_self_verification_by_peer_id
#print axioms BFTQuorumSafety.multi_lab_verification_safety
