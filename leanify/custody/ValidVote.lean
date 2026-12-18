import BFTQuorumSafety

/-!
# Consensus `valid_vote` Predicate

Resident Lean 4 form of the `bft-quorum` vote admission rule grounded in
`BFTQuorumSafety`:
  - Committee is non-empty, satisfies `< 1/3` Byzantine bound (`3 * maxByz < N`),
    has distinct `peerId`s (each peer has vote weight `<= 1`), and pins every
    verifier to `job.modelHash`.
  - Anti-self-verification: `worker.peerId` is excluded from the committee and
    cannot cast a vote (even with a spoofed model hash).
  - Voter is an admitted committee member with `voter.modelHash = job.modelHash`.
  - Non-equivocation and single-vote-per-job: the voter has no conflicting
    (nor duplicate) prior vote in `priorVotes` for the same `job.jobId`.

Per-vote instances are discharged with kernel `by decide` (no `native_decide`,
no `bv_decide`, no `ofReduceBool`, no `sorry`) and exported for dual-oracle
checking by both the resident `lk` kernel (including RV32 chip replay) and `nanoda_bin`.
-/

namespace LeanifyVote

open BFTQuorumSafety

/-- A previously observed vote in the consensus log. -/
structure PriorVote where
  peerId  : Nat
  jobId   : Nat
  verdict : BFTQuorumSafety.Verdict

/-- A candidate vote together with its worker, job, committee, and prior-vote context. -/
structure VoteInstance where
  worker     : BFTQuorumSafety.VerifierPeer Nat Nat
  job        : BFTQuorumSafety.InferenceJob Nat
  committee  : List (BFTQuorumSafety.VerifierPeer Nat Nat)
  voter      : BFTQuorumSafety.VerifierPeer Nat Nat
  verdict    : BFTQuorumSafety.Verdict
  priorVotes : List PriorVote
  maxByz     : Nat

/-- Compact primitive boolean combinators and arithmetic (tiny LKB closure). -/
noncomputable def bAnd (a b : Bool) : Bool := Bool.rec false b a
noncomputable def bOr (a b : Bool) : Bool := Bool.rec b true a
noncomputable def bNot (a : Bool) : Bool := Bool.rec true false a
def mul3 (n : Nat) : Nat := Nat.add n (Nat.add n n)
def ltNat (a b : Nat) : Bool := Nat.ble (Nat.succ a) b

/-- Compact structural length via `List.rec` (no `List.brecOn` bloat). -/
noncomputable def lenPeers (xs : List (BFTQuorumSafety.VerifierPeer Nat Nat)) : Nat :=
  List.rec Nat.zero (fun _ _ acc => Nat.succ acc) xs

/-- Exact equality on `VerifierPeer Nat Nat`. -/
noncomputable def peerEq (a b : BFTQuorumSafety.VerifierPeer Nat Nat) : Bool :=
  bAnd (Nat.beq a.peerId b.peerId) (Nat.beq a.modelHash b.modelHash)

/-- Exact equality on `BFTQuorumSafety.Verdict` via `Verdict.rec` (zero axioms, tiny LKB). -/
noncomputable def verdictEq (a b : BFTQuorumSafety.Verdict) : Bool :=
  BFTQuorumSafety.Verdict.rec
    (BFTQuorumSafety.Verdict.rec true false b)
    (BFTQuorumSafety.Verdict.rec false true b)
    a

/-- Check whether `p` appears in `xs` (via `List.rec`). -/
noncomputable def memPeer (p : BFTQuorumSafety.VerifierPeer Nat Nat)
    (xs : List (BFTQuorumSafety.VerifierPeer Nat Nat)) : Bool :=
  List.rec false (fun x _ acc => bOr (peerEq p x) acc) xs

/-- Check whether any entry in `xs` has `peerId = pid` (via `List.rec`). -/
noncomputable def hasPeerId (pid : Nat)
    (xs : List (BFTQuorumSafety.VerifierPeer Nat Nat)) : Bool :=
  List.rec false (fun x _ acc => bOr (Nat.beq x.peerId pid) acc) xs

/-- Check that all `peerId`s in `xs` are pairwise distinct (via `List.rec`). -/
noncomputable def distinctPeerIds (xs : List (BFTQuorumSafety.VerifierPeer Nat Nat)) : Bool :=
  List.rec true (fun x rest acc => bAnd (bNot (hasPeerId x.peerId rest)) acc) xs

/-- Check that every verifier in `xs` is pinned to `modelHash` (via `List.rec`). -/
noncomputable def allSameModel (mh : Nat)
    (xs : List (BFTQuorumSafety.VerifierPeer Nat Nat)) : Bool :=
  List.rec true (fun x _ acc => bAnd (Nat.beq x.modelHash mh) acc) xs

/-- Check that `voterId` has not previously voted (and in particular has not
    equivocated) for `jobId` in `priorVotes` (via `List.rec`). -/
noncomputable def noPriorVoteForJob (voterId jobId : Nat) (pvs : List PriorVote) : Bool :=
  List.rec true (fun pv _ acc => bAnd (bNot (bAnd (Nat.beq pv.jobId jobId) (Nat.beq pv.peerId voterId))) acc) pvs

/-- Check that `priorVotes` itself contains no conflicting verdicts for the same
    `(peerId, jobId)` pair (via `List.rec`). -/
noncomputable def noConflictWith (pv : PriorVote) (pvs : List PriorVote) : Bool :=
  List.rec true (fun q _ acc =>
    bAnd (Bool.rec true (verdictEq pv.verdict q.verdict)
            (bAnd (Nat.beq pv.jobId q.jobId) (Nat.beq pv.peerId q.peerId))) acc) pvs

noncomputable def historyConsistent (pvs : List PriorVote) : Bool :=
  List.rec true (fun pv rest acc => bAnd (noConflictWith pv rest) acc) pvs

/-- Resident Boolean decision procedure for `valid_vote`. -/
noncomputable def validVoteBool (v : VoteInstance) : Bool :=
  let nC := lenPeers v.committee
  bAnd (ltNat Nat.zero nC)
    (bAnd (ltNat (mul3 v.maxByz) nC)
      (bAnd (distinctPeerIds v.committee)
        (bAnd (allSameModel v.job.modelHash v.committee)
          (bAnd (bNot (hasPeerId v.worker.peerId v.committee))
            (bAnd (bNot (Nat.beq v.voter.peerId v.worker.peerId))
              (bAnd (memPeer v.voter v.committee)
                (bAnd (Nat.beq v.voter.modelHash v.job.modelHash)
                  (bAnd (noPriorVoteForJob v.voter.peerId v.job.jobId v.priorVotes)
                        (historyConsistent v.priorVotes)))))))))

/-- The resident consensus vote validity predicate `valid_vote`. -/
def valid_vote (v : VoteInstance) : Prop :=
  validVoteBool v = true

private theorem bool_false_ne_true (h : false = true) : False :=
  Eq.rec (motive := fun b _ => Bool.rec True False b) True.intro h

noncomputable instance (v : VoteInstance) : Decidable (valid_vote v) :=
  Bool.rec (motive := fun b => validVoteBool v = b → Decidable (valid_vote v))
    (fun h => isFalse (fun hc => bool_false_ne_true (Eq.trans (Eq.symm h) hc)))
    (fun h => isTrue h)
    (validVoteBool v)
    rfl

-- ============================================================================
-- Helper Soundness Bridges (Bool -> Prop)
-- ============================================================================

theorem bAnd_eq_true (a b : Bool) : bAnd a b = true ↔ a = true ∧ b = true := by
  cases a <;> cases b <;> simp [bAnd]

theorem bAnd_eq_false (a b : Bool) : bAnd a b = false ↔ a = false ∨ b = false := by
  cases a <;> cases b <;> simp [bAnd]

theorem bOr_eq_true (a b : Bool) : bOr a b = true ↔ a = true ∨ b = true := by
  cases a <;> cases b <;> simp [bOr]

theorem bOr_eq_false (a b : Bool) : bOr a b = false ↔ a = false ∧ b = false := by
  cases a <;> cases b <;> simp [bOr]

theorem bNot_eq_true (a : Bool) : bNot a = true ↔ a = false := by
  cases a <;> simp [bNot]

theorem mul3_eq (n : Nat) : mul3 n = 3 * n := by
  change n + (n + n) = 3 * n; omega

theorem ltNat_eq_true (a b : Nat) : ltNat a b = true ↔ a < b := by
  unfold ltNat
  rw [Nat.ble_eq]
  omega

theorem nat_beq_false_iff (a b : Nat) : Nat.beq a b = false ↔ a ≠ b := by
  constructor
  · intro hf heq
    rw [heq] at hf
    have ht : Nat.beq b b = true := Nat.beq_eq.mpr rfl
    rw [hf] at ht
    cases ht
  · intro hne
    cases h : Nat.beq a b with
    | false => rfl
    | true => exact absurd (Nat.beq_eq.mp h) hne

theorem lenPeers_eq_length : ∀ (xs : List (BFTQuorumSafety.VerifierPeer Nat Nat)),
    lenPeers xs = xs.length
  | [] => rfl
  | _ :: xs => by
    change Nat.succ (lenPeers xs) = xs.length + 1
    rw [lenPeers_eq_length xs]

theorem peerEq_eq_true_iff (a b : BFTQuorumSafety.VerifierPeer Nat Nat) :
    peerEq a b = true ↔ a = b := by
  cases a with
  | mk ap am =>
    cases b with
    | mk bp bm =>
      simp only [peerEq, bAnd_eq_true, Nat.beq_eq, BFTQuorumSafety.VerifierPeer.mk.injEq]

theorem memPeer_eq_true_iff (p : BFTQuorumSafety.VerifierPeer Nat Nat) :
    ∀ (xs : List (BFTQuorumSafety.VerifierPeer Nat Nat)), memPeer p xs = true ↔ p ∈ xs
  | [] => by simp [memPeer]
  | x :: xs => by
    change bOr (peerEq p x) (memPeer p xs) = true ↔ p ∈ x :: xs
    rw [bOr_eq_true, peerEq_eq_true_iff, List.mem_cons, memPeer_eq_true_iff p xs]

theorem hasPeerId_eq_false_iff (pid : Nat) :
    ∀ (xs : List (BFTQuorumSafety.VerifierPeer Nat Nat)),
      hasPeerId pid xs = false ↔ ∀ x ∈ xs, x.peerId ≠ pid
  | [] => by simp [hasPeerId]
  | x :: xs => by
    change bOr (Nat.beq x.peerId pid) (hasPeerId pid xs) = false ↔ ∀ y ∈ x :: xs, y.peerId ≠ pid
    rw [bOr_eq_false, nat_beq_false_iff, hasPeerId_eq_false_iff pid xs]
    constructor
    · rintro ⟨hne, hall⟩ y hy
      cases hy with
      | head => exact hne
      | tail _ htl => exact hall y htl
    · intro hall
      exact ⟨hall x (List.Mem.head xs), fun y hy => hall y (List.Mem.tail x hy)⟩

theorem distinctPeerIds_implies_nodup :
    ∀ (xs : List (BFTQuorumSafety.VerifierPeer Nat Nat)), distinctPeerIds xs = true → xs.Nodup
  | [], _ => List.Pairwise.nil
  | x :: xs, h => by
    change bAnd (bNot (hasPeerId x.peerId xs)) (distinctPeerIds xs) = true at h
    rw [bAnd_eq_true, bNot_eq_true] at h
    rcases h with ⟨hno, hrest⟩
    have hall := (hasPeerId_eq_false_iff x.peerId xs).mp hno
    refine List.Pairwise.cons ?_ (distinctPeerIds_implies_nodup xs hrest)
    intro z hz heq
    exact hall z hz (congrArg BFTQuorumSafety.VerifierPeer.peerId heq.symm)

theorem allSameModel_eq_true_iff (mh : Nat) :
    ∀ (xs : List (BFTQuorumSafety.VerifierPeer Nat Nat)),
      allSameModel mh xs = true ↔ ∀ x ∈ xs, x.modelHash = mh
  | [] => by simp [allSameModel]
  | x :: xs => by
    change bAnd (Nat.beq x.modelHash mh) (allSameModel mh xs) = true ↔ ∀ y ∈ x :: xs, y.modelHash = mh
    rw [bAnd_eq_true, Nat.beq_eq, allSameModel_eq_true_iff mh xs]
    constructor
    · rintro ⟨hx, hall⟩ y hy
      cases hy with
      | head => exact hx
      | tail _ htl => exact hall y htl
    · intro hall
      exact ⟨hall x (List.Mem.head xs), fun y hy => hall y (List.Mem.tail x hy)⟩

theorem noPriorVoteForJob_eq_true_iff (voterId jobId : Nat) :
    ∀ (pvs : List PriorVote),
      noPriorVoteForJob voterId jobId pvs = true ↔
      ∀ pv ∈ pvs, pv.jobId = jobId → pv.peerId ≠ voterId
  | [] => by simp [noPriorVoteForJob]
  | pv :: rest => by
    change bAnd (bNot (bAnd (Nat.beq pv.jobId jobId) (Nat.beq pv.peerId voterId)))
                (noPriorVoteForJob voterId jobId rest) = true ↔
           ∀ q ∈ pv :: rest, q.jobId = jobId → q.peerId ≠ voterId
    rw [bAnd_eq_true, bNot_eq_true, bAnd_eq_false, nat_beq_false_iff, nat_beq_false_iff,
        noPriorVoteForJob_eq_true_iff voterId jobId rest]
    constructor
    · rintro ⟨hhead, htail⟩ q hq hj
      cases hq with
      | head =>
        rcases hhead with hneJ | hneP
        · exact absurd hj hneJ
        · exact hneP
      | tail _ htl => exact htail q htl hj
    · intro hall
      refine ⟨?_, fun q hq hj => hall q (List.Mem.tail pv hq) hj⟩
      by_cases hj : pv.jobId = jobId
      · exact Or.inr (hall pv (List.Mem.head rest) hj)
      · exact Or.inl hj

private theorem valid_vote_parts (v : VoteInstance) (h : valid_vote v) :
    v.committee.length > 0 ∧
    3 * v.maxByz < v.committee.length ∧
    distinctPeerIds v.committee = true ∧
    allSameModel v.job.modelHash v.committee = true ∧
    hasPeerId v.worker.peerId v.committee = false ∧
    v.voter.peerId ≠ v.worker.peerId ∧
    memPeer v.voter v.committee = true ∧
    v.voter.modelHash = v.job.modelHash ∧
    noPriorVoteForJob v.voter.peerId v.job.jobId v.priorVotes = true := by
  unfold valid_vote validVoteBool at h
  dsimp only at h
  rw [bAnd_eq_true, bAnd_eq_true, bAnd_eq_true, bAnd_eq_true, bAnd_eq_true,
      bAnd_eq_true, bAnd_eq_true, bAnd_eq_true, bAnd_eq_true,
      bNot_eq_true, bNot_eq_true, lenPeers_eq_length, mul3_eq] at h
  rcases h with ⟨hlen, hbyz, hdist, hmod, hwOut, hneW, hmem, hvm, hnoPrior, _hHist⟩
  exact ⟨(ltNat_eq_true _ _).mp hlen,
         (ltNat_eq_true _ _).mp hbyz,
         hdist,
         hmod,
         hwOut,
         (nat_beq_false_iff v.voter.peerId v.worker.peerId).mp hneW,
         hmem,
         Nat.beq_eq.mp hvm,
         hnoPrior⟩

-- ============================================================================
-- Bridge Theorems to `BFTQuorumSafety`
-- ============================================================================

/-- Any valid vote comes from an admitted committee member pinned to `job.modelHash`,
    distinct from the worker, with no prior vote (or equivocation) on `job.jobId`. -/
theorem valid_vote_implies_admission (v : VoteInstance) (h : valid_vote v) :
    v.voter ∈ v.committee ∧
    v.voter.modelHash = v.job.modelHash ∧
    v.voter.peerId ≠ v.worker.peerId ∧
    (∀ pv ∈ v.priorVotes, pv.jobId = v.job.jobId → pv.peerId ≠ v.voter.peerId) := by
  have hp := valid_vote_parts v h
  exact ⟨(memPeer_eq_true_iff v.voter v.committee).mp hp.2.2.2.2.2.2.1,
         hp.2.2.2.2.2.2.2.1,
         hp.2.2.2.2.2.1,
         (noPriorVoteForJob_eq_true_iff v.voter.peerId v.job.jobId v.priorVotes).mp hp.2.2.2.2.2.2.2.2⟩

/-- Any valid vote guarantees anti-self-verification safety across every quorum `Q ⊆ committee`
    (`BFTQuorumSafety.anti_self_verification_by_peer_id`). -/
theorem valid_vote_implies_anti_self_verification (v : VoteInstance) (h : valid_vote v)
    (Q : List (BFTQuorumSafety.VerifierPeer Nat Nat))
    (hQsub : Q ⊆ v.committee) (hQnd : Q.Nodup) :
    BFTQuorumSafety.peerIdVoteContribution v.worker.peerId Q = 0 ∧
    BFTQuorumSafety.voteContribution v.worker Q = 0 ∧
    (∀ p ∈ Q, p.modelHash = v.job.modelHash) := by
  have hp := valid_vote_parts v h
  have hWorkerIdOut : ∀ p ∈ v.committee, p.peerId ≠ v.worker.peerId :=
    (hasPeerId_eq_false_iff v.worker.peerId v.committee).mp hp.2.2.2.2.1
  have hVerNd : v.committee.Nodup := distinctPeerIds_implies_nodup v.committee hp.2.2.1
  have hSameMod : ∀ p ∈ v.committee, p.modelHash = v.job.modelHash :=
    (allSameModel_eq_true_iff v.job.modelHash v.committee).mp hp.2.2.2.1
  exact BFTQuorumSafety.anti_self_verification_by_peer_id
    v.worker v.job v.committee Q hWorkerIdOut hVerNd hSameMod hQsub hQnd

/-- Any valid vote's committee satisfies BFT non-conflicting finalization safety under
    up to `v.maxByz` Byzantine faults (`BFTQuorumSafety.no_conflicting_finalization`). -/
theorem valid_vote_implies_no_conflicting_finalization (v : VoteInstance) (h : valid_vote v)
    (B : List (BFTQuorumSafety.VerifierPeer Nat Nat))
    (hBsub : B ⊆ v.committee) (hBlen : B.length ≤ v.maxByz)
    (voted : BFTQuorumSafety.VerifierPeer Nat Nat → BFTQuorumSafety.Verdict → Prop)
    (hHonest : BFTQuorumSafety.HonestNoEquivocation B voted) :
    ¬ (BFTQuorumSafety.HasQuorum v.committee voted BFTQuorumSafety.Verdict.MATCH ∧
       BFTQuorumSafety.HasQuorum v.committee voted BFTQuorumSafety.Verdict.MISMATCH) := by
  have hByzBound := (valid_vote_parts v h).2.1
  have hByz : 3 * B.length < v.committee.length := by omega
  exact BFTQuorumSafety.no_conflicting_finalization v.committee B voted hBsub hByz hHonest

/-- Tiny kernel-level conjunction intro for `bAnd` (zero `rw`/`congrArg` bloat). -/
theorem bAnd_true {a b : Bool} (ha : a = true) (hb : b = true) : bAnd a b = true :=
  Eq.rec (motive := fun x _ => bAnd x b = true)
    (Eq.rec (motive := fun y _ => bAnd true y = true) rfl (Eq.symm hb))
    (Eq.symm ha)

/-- Structured introduction rule for `valid_vote v` from per-clause `by decide` checks.
    Allows each clause to be discharged independently by kernel `by decide` within
    the RV32 chip's 96 KB per-declaration arena while preserving `derived[]` (zero axioms). -/
theorem valid_vote_intro (v : VoteInstance)
    (hLen : ltNat Nat.zero (lenPeers v.committee) = true)
    (hByz : ltNat (mul3 v.maxByz) (lenPeers v.committee) = true)
    (hDist : distinctPeerIds v.committee = true)
    (hMod : allSameModel v.job.modelHash v.committee = true)
    (hWOut : bNot (hasPeerId v.worker.peerId v.committee) = true)
    (hWNe : bNot (Nat.beq v.voter.peerId v.worker.peerId) = true)
    (hMem : memPeer v.voter v.committee = true)
    (hVMod : Nat.beq v.voter.modelHash v.job.modelHash = true)
    (hNoPr : noPriorVoteForJob v.voter.peerId v.job.jobId v.priorVotes = true)
    (hHist : historyConsistent v.priorVotes = true) :
    valid_vote v :=
  bAnd_true hLen
    (bAnd_true hByz
      (bAnd_true hDist
        (bAnd_true hMod
          (bAnd_true hWOut
            (bAnd_true hWNe
              (bAnd_true hMem
                (bAnd_true hVMod
                  (bAnd_true hNoPr hHist))))))))

-- ============================================================================
-- Non-Vacuity Concrete Witness (Pure Kernel `by decide`)
-- ============================================================================

def sampleValidVote : VoteInstance :=
  { worker := ⟨0, 42⟩
    job := ⟨7, 42⟩
    committee := [⟨1, 42⟩, ⟨2, 42⟩, ⟨3, 42⟩, ⟨4, 42⟩]
    voter := ⟨2, 42⟩
    verdict := .MATCH
    priorVotes := [⟨1, 7, .MATCH⟩]
    maxByz := 1 }

theorem sample_vote_valid : valid_vote sampleValidVote := by
  decide

end LeanifyVote
