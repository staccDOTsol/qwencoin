/-!
# Machine-Checked Game-Theoretic Deterrence & Whistleblower Dominance (`p4i/v2`)

Pure Lean 4 standard library formalization (zero external dependencies, zero
floating-point arithmetic, complete kernel-checked proofs over the standard
Lean logical foundation only).

All expected values are represented as exact integers scaled by a strictly
positive common denominator (`D > 0` for detection/challenge probabilities
`p / D`, `q / D`, and `K >= 2` for blind commit-reveal guessing over `K`
distinct candidate outputs). Because multiplying both sides of an inequality
by a strictly positive integer preserves strict order, every inequality proved
below is mathematically equivalent to the exact rational expected-value
inequality, with zero rounding error.

Scope Notice:
  This file provides machine-checked proofs of exact-integer game-theoretic
  payoff inequalities under explicit economic assumptions (rational payoff
  maximization, positive open-challenger detection probability, and enforced
  slashable bonds). It is experimental unaudited research software, not
  financial advice or a guarantee against off-model attacks (e.g., side
  channels, key compromise, or zero honest challengers).
-/

namespace P4I.CartelGame

/-! ## Section 1: Single-Cheater Model-Substitution Deterrence -/

/-- Exact integer expected payoff of an honest worker, scaled by `D > 0`.
    An honest worker pays `honestCost` and receives `payout` with probability `1`. -/
def honestEVScaled (D payout honestCost : Nat) : Int :=
  (D : Int) * ((payout : Int) - (honestCost : Int))

/-- Exact integer expected payoff of a dishonest worker who substitutes a cheaper
    model saving `deltaC` in compute cost, scaled by `D > 0`.
    - With probability `(D - p) / D` (undetected): collects `payout`, paying `honestCost - deltaC`.
    - With probability `p / D` (detected & slashed): forfeits `payout` and loses `bondA`,
      still having paid `honestCost - deltaC`. -/
def cheatEVScaled (D p bondA payout honestCost deltaC : Nat) : Int :=
  ((D - p : Nat) : Int) * ((payout : Int) - ((honestCost : Int) - (deltaC : Int))) +
    (p : Int) * (-(bondA : Int) - ((honestCost : Int) - (deltaC : Int)))

/-- Scaled net cheating gain relative to honest execution (`cheatEV - honestEV`, scaled by `D`). -/
def cheatGainScaled (D p bondA payout honestCost deltaC : Nat) : Int :=
  cheatEVScaled D p bondA payout honestCost deltaC - honestEVScaled D payout honestCost

/-- Closed-form exact integer identity for the scaled cheating gain:
    `D * (EV_cheat - EV_honest) = D * deltaC - p * (bondA + payout)`. -/
theorem cheatGainScaled_eq
    (D p bondA payout honestCost deltaC : Nat)
    (hpD : p ≤ D) :
    cheatGainScaled D p bondA payout honestCost deltaC =
      (D : Int) * (deltaC : Int) - (p : Int) * ((bondA : Int) + (payout : Int)) := by
  unfold cheatGainScaled cheatEVScaled honestEVScaled
  rw [Int.ofNat_sub hpD]
  simp only [Int.sub_mul, Int.mul_sub, Int.mul_add, Int.mul_neg]
  omega

/-- **Headline Theorem 1 (`single_cheater_negative_ev`):**
    If a dishonest worker saves compute `deltaC` by substituting a cheap model,
    faces detection probability `p / D` (`0 < p ≤ D`, `0 < D`), and loses
    `bondA + payout` upon slash, then whenever `p * (bondA + payout) > D * deltaC`,
    the worker's rational cheating expected payoff is STRICTLY LESS than honest
    execution expected payoff. -/
theorem single_cheater_negative_ev
    (D p bondA payout honestCost deltaC : Nat)
    (_hp : 0 < p) (_hD : 0 < D) (hpD : p ≤ D)
    (hdet : p * (bondA + payout) > D * deltaC) :
    cheatEVScaled D p bondA payout honestCost deltaC <
      honestEVScaled D payout honestCost := by
  have hgain := cheatGainScaled_eq D p bondA payout honestCost deltaC hpD
  have hdetInt : ((D * deltaC : Nat) : Int) < ((p * (bondA + payout) : Nat) : Int) :=
    Int.ofNat_lt.mpr hdet
  simp only [Int.natCast_mul, Int.natCast_add] at hdetInt
  unfold cheatGainScaled at hgain
  omega

/-! ## Section 2: Closed-Form Minimum Safe Bond Sufficiency & Tightness -/

/-- Exact integer floor threshold `(D * deltaC) / p` for the minimum slashable bond. -/
def minSafeBondFloor (D deltaC p : Nat) : Nat :=
  (D * deltaC) / p

/-- Arithmetic lemma: if `p > 0` and `bondA > (D * deltaC) / p`, then `p * bondA > D * deltaC`. -/
theorem mul_bond_gt_of_gt_div
    (D deltaC p bondA : Nat)
    (hp : 0 < p)
    (hbond : bondA > minSafeBondFloor D deltaC p) :
    p * bondA > D * deltaC := by
  unfold minSafeBondFloor at hbond
  have hdiv : p * ((D * deltaC) / p) + (D * deltaC) % p = D * deltaC :=
    Nat.div_add_mod (D * deltaC) p
  have hmod : (D * deltaC) % p < p := Nat.mod_lt (D * deltaC) hp
  have hge : (D * deltaC) / p + 1 ≤ bondA := hbond
  have hmul : p * ((D * deltaC) / p + 1) ≤ p * bondA := Nat.mul_le_mul_left p hge
  rw [Nat.mul_add, Nat.mul_one] at hmul
  omega

/-- **Headline Theorem 2 (`min_bond_sufficiency`):**
    Any slashable worker bond strictly above the closed-form integer floor
    `bondA > (D * deltaC) / p` guarantees strictly negative cheating gain
    (`cheatGainScaled < 0`, i.e., `cheatEVScaled < honestEVScaled`) for EVERY
    non-negative job payout `payout` and honest compute cost `honestCost`. -/
theorem min_bond_sufficiency
    (D p bondA payout honestCost deltaC : Nat)
    (hp : 0 < p) (hD : 0 < D) (hpD : p ≤ D)
    (hbond : bondA > (D * deltaC) / p) :
    cheatGainScaled D p bondA payout honestCost deltaC < 0 := by
  have hpb : p * bondA > D * deltaC := mul_bond_gt_of_gt_div D deltaC p bondA hp hbond
  have hdet : p * (bondA + payout) > D * deltaC := by
    rw [Nat.mul_add]
    omega
  have hlt := single_cheater_negative_ev D p bondA payout honestCost deltaC hp hD hpD hdet
  unfold cheatGainScaled
  omega

/-- Exact tightness: when `p ∣ D * deltaC` and `payout = 0`, setting `bondA = (D * deltaC) / p`
    yields exactly zero cheating gain (break-even), proving `bondA > (D * deltaC) / p`
    (equivalently `bondA ≥ (D * deltaC) / p + 1`) is the sharpest possible universal bound. -/
theorem min_bond_exact_tightness
    (D p honestCost deltaC : Nat)
    (hpD : p ≤ D)
    (hdvd : p ∣ D * deltaC) :
    cheatGainScaled D p ((D * deltaC) / p) 0 honestCost deltaC = 0 := by
  rw [cheatGainScaled_eq D p ((D * deltaC) / p) 0 honestCost deltaC hpD]
  have hmul : p * ((D * deltaC) / p) = D * deltaC := Nat.mul_div_cancel' hdvd
  have hmulInt : ((p * ((D * deltaC) / p) : Nat) : Int) = ((D * deltaC : Nat) : Int) := by
    rw [hmul]
  simp only [Int.natCast_mul] at hmulInt
  simp only [Int.natCast_zero, Int.add_zero]
  omega

/-! ## Section 3: Two-Party Collusion Cartel Joint Deterrence -/

/-- Exact integer joint expected payoff of honest Worker A + honest Attester B,
    scaled by `D > 0`. Together they earn `escrow` and incur total honest compute
    cost `honestTotalCost`. -/
def honestJointEVScaled (D escrow honestTotalCost : Nat) : Int :=
  (D : Int) * ((escrow : Int) - (honestTotalCost : Int))

/-- Worker A's individual scaled expected payoff when colluding with Attester B:
    Worker A collects `escrow`, pays an internal bribe `bribe` to B if unchallenged,
    saves compute `deltaC`, and loses `bondA + escrow` if an open challenger catches
    the fraud with probability `q / D`. -/
def workerACartelEVScaled
    (D q bondA escrow bribe honestCostA deltaC : Nat) : Int :=
  ((D - q : Nat) : Int) * ((escrow : Int) - (bribe : Int) - ((honestCostA : Int) - (deltaC : Int))) +
    (q : Int) * (-(bondA : Int) - ((honestCostA : Int) - (deltaC : Int)))

/-- Attester B's individual scaled expected payoff when colluding with Worker A:
    Attester B receives the internal bribe `bribe` if unchallenged, saves verification
    overhead `bribeOverhead`, and loses `bondB` if an open challenger catches the cartel
    with probability `q / D`. -/
def attesterBCartelEVScaled
    (D q bondB bribe honestCostB bribeOverhead : Nat) : Int :=
  ((D - q : Nat) : Int) * ((bribe : Int) - ((honestCostB : Int) - (bribeOverhead : Int))) +
    (q : Int) * (-(bondB : Int) - ((honestCostB : Int) - (bribeOverhead : Int)))

/-- Combined joint scaled expected payoff of the colluding `(Worker A, Attester B)` cartel
    against open permissionless challenge probability `q / D`. -/
def cartelJointEVScaled
    (D q bondA bondB escrow honestTotalCost deltaC bribeOverhead : Nat) : Int :=
  ((D - q : Nat) : Int) *
      ((escrow : Int) - ((honestTotalCost : Int) - ((deltaC : Int) + (bribeOverhead : Int)))) +
    (q : Int) *
      (-((bondA : Int) + (bondB : Int)) -
        ((honestTotalCost : Int) - ((deltaC : Int) + (bribeOverhead : Int))))

/-- Internal bribe cancellation lemma: summing Worker A's and Attester B's individual
    collusion EVs cancels `bribe` identically, yielding `cartelJointEVScaled`. -/
theorem cartel_internal_bribe_cancels
    (D q bondA bondB escrow bribe honestCostA honestCostB deltaC bribeOverhead : Nat) :
    workerACartelEVScaled D q bondA escrow bribe honestCostA deltaC +
      attesterBCartelEVScaled D q bondB bribe honestCostB bribeOverhead =
    cartelJointEVScaled D q bondA bondB escrow (honestCostA + honestCostB) deltaC bribeOverhead := by
  unfold workerACartelEVScaled attesterBCartelEVScaled cartelJointEVScaled
  simp only [Int.natCast_add, Int.mul_sub, Int.mul_add, Int.mul_neg]
  omega

/-- Scaled net joint cartel payoff relative to honest execution (`cartelJointEV - honestJointEV`). -/
def cartelJointGainScaled
    (D q bondA bondB escrow honestTotalCost deltaC bribeOverhead : Nat) : Int :=
  cartelJointEVScaled D q bondA bondB escrow honestTotalCost deltaC bribeOverhead -
    honestJointEVScaled D escrow honestTotalCost

/-- Closed-form exact integer identity for the joint cartel gain over honest execution:
    `D * (EV_cartel - EV_honest) = D * (deltaC + bribeOverhead) - q * (bondA + bondB + escrow)`. -/
theorem cartelJointGainScaled_eq
    (D q bondA bondB escrow honestTotalCost deltaC bribeOverhead : Nat)
    (hqD : q ≤ D) :
    cartelJointGainScaled D q bondA bondB escrow honestTotalCost deltaC bribeOverhead =
      (D : Int) * ((deltaC : Int) + (bribeOverhead : Int)) -
        (q : Int) * ((bondA : Int) + (bondB : Int) + (escrow : Int)) := by
  unfold cartelJointGainScaled cartelJointEVScaled honestJointEVScaled
  rw [Int.ofNat_sub hqD]
  simp only [Int.sub_mul, Int.mul_sub, Int.mul_add, Int.mul_neg]
  omega

/-- **Headline Theorem 3 (`cartel_joint_ev_negative`):**
    When Worker A and Attester B collude with combined slashable stake `bondA + bondB`
    against open permissionless challenge probability `q / D` (`0 < q ≤ D`, `0 < D`),
    whenever `q * (bondA + bondB + escrow) > D * (deltaC + bribeOverhead)`, the joint
    cartel net payoff over honest execution is STRICTLY NEGATIVE
    (`cartelJointGainScaled < 0`, equivalently `cartelJointEVScaled < honestJointEVScaled`). -/
theorem cartel_joint_ev_negative
    (D q bondA bondB escrow honestTotalCost deltaC bribeOverhead : Nat)
    (_hq : 0 < q) (_hD : 0 < D) (hqD : q ≤ D)
    (hdet : q * (bondA + bondB + escrow) > D * (deltaC + bribeOverhead)) :
    cartelJointGainScaled D q bondA bondB escrow honestTotalCost deltaC bribeOverhead < 0 := by
  rw [cartelJointGainScaled_eq D q bondA bondB escrow honestTotalCost deltaC bribeOverhead hqD]
  have hdetInt :
      ((D * (deltaC + bribeOverhead) : Nat) : Int) <
        ((q * (bondA + bondB + escrow) : Nat) : Int) :=
    Int.ofNat_lt.mpr hdet
  simp only [Int.natCast_mul, Int.natCast_add] at hdetInt
  omega

/-- Corollary: if `bribeOverhead` is instead a deadweight coordination cost *paid* by
    the cartel (rather than skipped-verification savings), the same deterrence inequality
    `q * (bondA + bondB + escrow) > D * (deltaC + bribeOverhead)` makes joint cartel gain
    strictly even more negative. -/
theorem cartel_joint_ev_negative_with_coord_cost
    (D q bondA bondB escrow deltaC bribeOverhead : Nat)
    (hdet : q * (bondA + bondB + escrow) > D * (deltaC + bribeOverhead)) :
    (D : Int) * ((deltaC : Int) - (bribeOverhead : Int)) -
      (q : Int) * ((bondA : Int) + (bondB : Int) + (escrow : Int)) < 0 := by
  have hdetInt :
      ((D * (deltaC + bribeOverhead) : Nat) : Int) <
        ((q * (bondA + bondB + escrow) : Nat) : Int) :=
    Int.ofNat_lt.mpr hdet
  have hDbo : (0 : Int) ≤ (D : Int) * (bribeOverhead : Int) :=
    Int.mul_nonneg (Int.natCast_nonneg D) (Int.natCast_nonneg bribeOverhead)
  simp only [Int.natCast_mul, Int.natCast_add, Int.mul_sub, Int.mul_add] at hdetInt ⊢
  omega

/-! ## Section 4: Whistleblower Defection Strict Dominance (Breaks 2-Party Equilibrium) -/

/-- Exact integer challenger bounty paid from Worker A's slashed bond `slashA`
    at basis-point share `bps` (`DEFAULT_CHALLENGER_BOUNTY_BPS = 5000` -> `50%`). -/
def challengerBounty (slashA bps : Nat) : Nat :=
  (slashA * bps) / 10000

/-- Attester B's scaled expected payoff when accepting Worker A's bribe `bribe`,
    facing open-challenger slash probability `q / D` (`0 ≤ q ≤ D`) on Attester B's
    bond `bondB`. -/
def attesterColludeEVScaled (D q bribe bondB : Nat) : Int :=
  ((D - q : Nat) : Int) * (bribe : Int) - (q : Int) * (bondB : Int)

/-- Attester B's scaled expected payoff when defecting and submitting a valid
    `p4i_dispute_step` fraud proof against cheating Worker A: receives the deterministic
    protocol bounty `challengerBounty slashA bps` with zero slashing risk on `bondB`. -/
def attesterWhistleblowEVScaled (D slashA bps : Nat) : Int :=
  (D : Int) * (challengerBounty slashA bps : Int)

/-- Helper: strict dominance for any specific `bribe < challengerBounty slashA bps`,
    under ANY open-challenger probability `q / D` (including `q = 0`, where no
    third-party challenger even exists). -/
theorem whistleblower_dominates_for_bribe
    (D q slashA bps bondB bribe : Nat)
    (hD : 0 < D) (hqD : q ≤ D)
    (hbounty : challengerBounty slashA bps > bribe) :
    attesterColludeEVScaled D q bribe bondB <
      attesterWhistleblowEVScaled D slashA bps := by
  unfold attesterColludeEVScaled attesterWhistleblowEVScaled
  rw [Int.ofNat_sub hqD, Int.sub_mul]
  have hqbribe : (0 : Int) ≤ (q : Int) * (bribe : Int) :=
    Int.mul_nonneg (Int.natCast_nonneg q) (Int.natCast_nonneg bribe)
  have hqbond : (0 : Int) ≤ (q : Int) * (bondB : Int) :=
    Int.mul_nonneg (Int.natCast_nonneg q) (Int.natCast_nonneg bondB)
  have hmulNat : D * bribe < D * challengerBounty slashA bps :=
    Nat.mul_lt_mul_of_pos_left hbounty hD
  have hmulInt : ((D * bribe : Nat) : Int) < ((D * challengerBounty slashA bps : Nat) : Int) :=
    Int.ofNat_lt.mpr hmulNat
  simp only [Int.natCast_mul] at hmulInt
  omega

/-- **Headline Theorem 4 (`whistleblower_defection_dominates`):**
    For ANY bribe `bribe ≤ escrow` offered by Worker A to Attester B, if the
    protocol challenger bounty `challengerBounty slashA bps = (slashA * bps) / 10000`
    strictly exceeds `escrow` (hence strictly exceeds every feasible `bribe ≤ escrow`),
    defecting and submitting a fraud proof STRICTLY DOMINATES accepting the bribe for
    every external challenge probability `q / D` (`0 ≤ q ≤ D`), breaking every 2-party
    `(Cheat, Collude)` collusion equilibrium. -/
theorem whistleblower_defection_dominates
    (D q slashA bps bondB escrow : Nat)
    (hD : 0 < D) (hqD : q ≤ D)
    (hbounty : challengerBounty slashA bps > escrow) :
    ∀ bribe : Nat, bribe ≤ escrow →
      attesterColludeEVScaled D q bribe bondB <
        attesterWhistleblowEVScaled D slashA bps := by
  intro bribe hbribe
  exact whistleblower_dominates_for_bribe D q slashA bps bondB bribe hD hqD (by omega)

/-- Attester B's two actions when Worker A cheats and offers a bribe. -/
inductive AttesterAction where
  | collude
  | whistleblow
  deriving DecidableEq

/-- Attester B's scaled expected payoff as a function of action choice. -/
def attesterPayoffScaled
    (D q slashA bps bondB bribe : Nat) : AttesterAction → Int
  | .collude => attesterColludeEVScaled D q bribe bondB
  | .whistleblow => attesterWhistleblowEVScaled D slashA bps

/-- Formal Nash-equilibrium refutation: for ANY bribe `bribe ≤ escrow`, when
    `challengerBounty slashA bps > escrow`, choosing `AttesterAction.collude` is NOT
    a best response for Attester B — hence `(Cheat, Collude)` can NEVER be a Nash
    equilibrium of the 2-party game. -/
theorem no_collusion_nash_equilibrium
    (D q slashA bps bondB escrow bribe : Nat)
    (hD : 0 < D) (hqD : q ≤ D)
    (hbribe : bribe ≤ escrow)
    (hbounty : challengerBounty slashA bps > escrow) :
    ¬ (∀ a : AttesterAction,
        attesterPayoffScaled D q slashA bps bondB bribe a ≤
          attesterPayoffScaled D q slashA bps bondB bribe .collude) := by
  intro hNash
  have hdev := hNash .whistleblow
  have hdom := whistleblower_defection_dominates D q slashA bps bondB escrow hD hqD hbounty bribe hbribe
  dsimp [attesterPayoffScaled] at hdev
  omega

/-- Concrete `p4i/v2` `50%` bounty (`bps = 5000`) instantiation for ANY bribe up to the
    full escrow (`bribe ≤ escrow`): because integer floor division satisfies
    `(bondA * 5000) / 10000 = bondA / 2`, requiring `bondA ≥ 2 * escrow + 2`
    (strictly above the odd boundary `2 * escrow + 1`) guarantees
    `challengerBounty bondA 5000 > escrow ≥ bribe`, so whistleblowing strictly dominates. -/
theorem whistleblower_50pct_full_escrow_bribe
    (D q bondA bondB escrow : Nat)
    (hD : 0 < D) (hqD : q ≤ D)
    (hbond : bondA ≥ 2 * escrow + 2) :
    ∀ bribe : Nat, bribe ≤ escrow →
      attesterColludeEVScaled D q bribe bondB <
        attesterWhistleblowEVScaled D bondA 5000 := by
  apply whistleblower_defection_dominates D q bondA 5000 bondB escrow hD hqD
  unfold challengerBounty
  omega

/-- Concrete `p4i/v2` `50%` bounty (`bps = 5000`) instantiation for any strictly
    worker-profitable bribe (`bribe < escrow`, where Worker A retains at least 1 sat):
    `bondA > 2 * escrow` suffices for `challengerBounty bondA 5000 ≥ escrow > bribe`,
    so whistleblowing strictly dominates. -/
theorem whistleblower_50pct_strict_bribe
    (D q bondA bondB escrow bribe : Nat)
    (hD : 0 < D) (hqD : q ≤ D)
    (hbribe : bribe < escrow)
    (hbond : bondA > 2 * escrow) :
    attesterColludeEVScaled D q bribe bondB <
      attesterWhistleblowEVScaled D bondA 5000 := by
  apply whistleblower_dominates_for_bribe D q bondA 5000 bondB bribe hD hqD
  unfold challengerBounty
  omega

/-! ## Section 5: Sealed Commit-Reveal Copycat Impossibility -/

/-- Exact integer expected payoff of a lazy copycat verifier under blind commit-reveal,
    scaled by `K ≥ 2` distinct equiprobable candidate outputs:
    - With probability `1 / K`: guesses the matching output and collects `bounty`.
    - With probability `(K - 1) / K`: commits to a wrong output (or refuses to reveal)
      and loses `bond`. -/
def copycatEVScaled (K bounty bond : Nat) : Int :=
  (bounty : Int) - ((K - 1 : Nat) : Int) * (bond : Int)

/-- Exact integer expected payoff of an honest verifier who runs the advertised model
    at compute cost `verifyCost`, commits to the true output, and collects `bounty`
    with probability `1`, scaled by `K`. -/
def honestVerifierEVScaled (K bounty verifyCost : Nat) : Int :=
  (K : Int) * ((bounty : Int) - (verifyCost : Int))

/-- Under blind commit-reveal over `K ≥ 2` distinct outputs, any copycat facing
    `bond > bounty` has STRICTLY NEGATIVE expected payoff (`< 0`). -/
theorem copycat_strictly_negative_ev
    (K bounty bond : Nat)
    (hK : K ≥ 2)
    (hbond : bond > bounty) :
    copycatEVScaled K bounty bond < 0 := by
  unfold copycatEVScaled
  have hKm1 : 1 ≤ K - 1 := by omega
  have hmul : 1 * bond ≤ (K - 1) * bond := Nat.mul_le_mul_right bond hKm1
  rw [Nat.one_mul] at hmul
  have hlt : bounty < (K - 1) * bond := Nat.lt_of_lt_of_le hbond hmul
  have hltInt : (bounty : Int) < (((K - 1) * bond : Nat) : Int) := Int.ofNat_lt.mpr hlt
  rw [Int.natCast_mul] at hltInt
  omega

/-- **Headline Theorem 5 (`copycat_fails_commit_binding`):**
    Under `p4i/v2` blind commit-reveal (`p4i_commit` -> `p4i_reveal`), a lazy copycat
    guessing among `K ≥ 2` distinct candidate outputs has STRICTLY WORSE expected payoff
    than an individually rational honest verifier (`verifyCost ≤ bounty`) whenever
    `bond > bounty`. -/
theorem copycat_fails_commit_binding
    (K bounty bond verifyCost : Nat)
    (hK : K ≥ 2)
    (hbond : bond > bounty)
    (hrational : verifyCost ≤ bounty) :
    copycatEVScaled K bounty bond < honestVerifierEVScaled K bounty verifyCost := by
  have hneg : copycatEVScaled K bounty bond < 0 :=
    copycat_strictly_negative_ev K bounty bond hK hbond
  have hhonest : 0 ≤ honestVerifierEVScaled K bounty verifyCost := by
    unfold honestVerifierEVScaled
    exact Int.mul_nonneg (Int.natCast_nonneg K) (by omega)
  omega

/-- Non-reveal griefing does not rescue a copycat: if refusing to reveal upon a wrong
    guess forfeits `revealBond ≥ bond`, the copycat remains strictly worse off than an
    individually rational honest verifier. -/
theorem copycat_non_reveal_also_loses
    (K bounty bond revealBond verifyCost : Nat)
    (hK : K ≥ 2)
    (hbond : bond > bounty)
    (hrev : revealBond ≥ bond)
    (hrational : verifyCost ≤ bounty) :
    copycatEVScaled K bounty revealBond < honestVerifierEVScaled K bounty verifyCost :=
  copycat_fails_commit_binding K bounty revealBond verifyCost hK (by omega) hrational

/-! ## Section 6: Concrete `p4i/v2` Parameter Sanity Witness -/

/-- Concrete `p4i/v2` parameter instantiation (`escrow = 1_000` sats, `bounty = 250` sats,
    `bondA = 10_000` sats, `bondB = 10_000` sats, `deltaC = 500` sats, `bribeOverhead = 100` sats,
    detection `p / D = 1 / 10`, open challenge `q / D = 1 / 20`, `bps = 5000`, `K = 2`):
    all five deterrence properties hold simultaneously in exact integer arithmetic. -/
theorem p4i_v2_concrete_protocol_deterrence :
    cheatEVScaled 10 1 10000 750 600 500 < honestEVScaled 10 750 600 ∧
    cheatGainScaled 10 1 10000 750 600 500 < 0 ∧
    cartelJointGainScaled 20 1 10000 10000 1000 700 500 100 < 0 ∧
    (∀ bribe : Nat, bribe ≤ 1000 →
      attesterColludeEVScaled 20 1 bribe 10000 < attesterWhistleblowEVScaled 20 10000 5000) ∧
    copycatEVScaled 2 250 10000 < honestVerifierEVScaled 2 250 50 := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · exact single_cheater_negative_ev 10 1 10000 750 600 500
      (by omega) (by omega) (by omega) (by omega)
  · exact min_bond_sufficiency 10 1 10000 750 600 500
      (by omega) (by omega) (by omega) (by omega)
  · exact cartel_joint_ev_negative 20 1 10000 10000 1000 700 500 100
      (by omega) (by omega) (by omega) (by omega)
  · exact whistleblower_50pct_full_escrow_bribe 20 1 10000 10000 1000
      (by omega) (by omega) (by omega)
  · exact copycat_fails_commit_binding 2 250 10000 50
      (by omega) (by omega) (by omega)

end P4I.CartelGame

/-! ## Section 7: Kernel Foundation Audit (`#print axioms` on EVERY Headline Theorem) -/

#print axioms P4I.CartelGame.single_cheater_negative_ev
#print axioms P4I.CartelGame.min_bond_sufficiency
#print axioms P4I.CartelGame.cartel_joint_ev_negative
#print axioms P4I.CartelGame.whistleblower_defection_dominates
#print axioms P4I.CartelGame.copycat_fails_commit_binding
#print axioms P4I.CartelGame.min_bond_exact_tightness
#print axioms P4I.CartelGame.cartel_internal_bribe_cancels
#print axioms P4I.CartelGame.cartel_joint_ev_negative_with_coord_cost
#print axioms P4I.CartelGame.whistleblower_dominates_for_bribe
#print axioms P4I.CartelGame.no_collusion_nash_equilibrium
#print axioms P4I.CartelGame.whistleblower_50pct_full_escrow_bribe
#print axioms P4I.CartelGame.whistleblower_50pct_strict_bribe
#print axioms P4I.CartelGame.copycat_strictly_negative_ev
#print axioms P4I.CartelGame.copycat_non_reveal_also_loses
#print axioms P4I.CartelGame.p4i_v2_concrete_protocol_deterrence
