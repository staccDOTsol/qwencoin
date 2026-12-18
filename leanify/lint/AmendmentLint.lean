/-!
# Leanify/1 Pre-Enactment Amendment Linter & 4-Tier Provenance Model (`spec/07`)

Self-contained Lean 4 (`v4.36.0`, core `Init` only, zero Mathlib, zero `sorry`,
zero `native_decide`) formalization of:
  1. Strict 4-tier epistemic provenance (`provedInLean`, `officialRecord`,
     `mechanicalCheck`, `dualReading`) with a kernel-checked non-escalation
     theorem (`entersClaimChannel p = true <-> p = .provedInLean`).
  2. Typed fault taxonomy (`FaultKind`) and operational strength (`slip` | `strong`).
  3. Pre-enactment amendment linting (`applyOps` then `lintCorpus`) over a
     structured corpus of sections, sibling designations, typed cross-references
     (carrying `intendedConcept` to catch silent renumbering repoints),
     definitions, and epoch-windowed rules.
  4. Two kernel-checked end-to-end demonstrations (`by decide`, zero compiler trust):
       - H.R. 930 ("Stop the Wait Act") original bill -> exact structural,
         designation, silent-repoint, and temporal-overlap findings; revised -> `[]`.
       - Qwencoin protocol amendment (seed move + renumbered custody policy +
         overlapping fee window) -> exact findings; revised -> `[]`.
-/

namespace Leanify.Lint

/-! ## 1. Four-Tier Epistemic Provenance (Strict Non-Escalation) -/

inductive Provenance where
  | provedInLean
  | officialRecord
  | mechanicalCheck
  | dualReading
  deriving DecidableEq, Repr

/-- Only kernel-checked Lean proofs may enter the trusted claim channel. -/
def entersClaimChannel : Provenance -> Bool
  | .provedInLean => true
  | .officialRecord => false
  | .mechanicalCheck => false
  | .dualReading => false

theorem entersClaimChannel_iff_proved (p : Provenance) :
    entersClaimChannel p = true <-> p = .provedInLean := by
  cases p <;> simp [entersClaimChannel]

theorem mechanicalCheck_never_enters_channel :
    entersClaimChannel .mechanicalCheck = false := rfl

theorem officialRecord_never_enters_channel :
    entersClaimChannel .officialRecord = false := rfl

theorem dualReading_never_enters_channel :
    entersClaimChannel .dualReading = false := rfl

/-! ## 2. Fault Taxonomy, Strength, Structural Levels, and Rule Kinds -/

inductive FaultKind where
  | danglingRef
  | selfReference
  | wrongReference
  | noAntecedent
  | wrongLevelWord
  | duplicateDesignation
  | designationGap
  | conflictingFigures
  | conflictingRules
  | conflictingDefinitions
  | circularDefinition
  | vacuousCondition
  | pastAtEnactment
  | spent
  | substitution
  | missingWord
  | extraWord
  deriving DecidableEq, Repr

inductive FaultStrength where
  | slip
  | strong
  deriving DecidableEq, Repr

inductive LevelKind where
  | section
  | subsection
  | paragraph
  | subparagraph
  | sentence
  deriving DecidableEq, Repr

inductive RuleKind where
  | duty
  | permission
  | definition
  | penalty
  deriving DecidableEq, Repr

structure Finding where
  kind : FaultKind
  site : String
  provenance : Provenance
  strength : FaultStrength
  ruleApplied : String
  deriving DecidableEq, Repr

/-! ## 3. Structured Corpus, Cross-References, and Typed Normative Rules -/

structure CrossRef where
  fromSite : String
  quotedText : String
  targetId : String
  intendedConcept : String
  deriving DecidableEq, Repr

structure SectionNode where
  id : String
  parentId : String
  designation : Nat
  level : LevelKind
  childLevel : Option LevelKind
  concept : String
  active : Bool
  bodyHasRequiredWord : Bool
  refs : List CrossRef
  deriving DecidableEq, Repr

structure RuleCard where
  ruleId : String
  kind : RuleKind
  scope : String
  subject : String
  value : Nat
  effectiveFrom : Nat
  effectiveUntil : Nat
  guardMin : Nat
  guardMax : Nat
  termName : String
  defHash : Nat
  dependsOnTerm : Option String
  active : Bool
  deriving DecidableEq, Repr

structure Corpus where
  nodes : List SectionNode
  rules : List RuleCard
  deriving DecidableEq, Repr

/-! ## 4. Amendment Operations (Applied to a Copy Before Enactment) -/

inductive AmendmentOp where
  | deleteNode (editSite : String) (targetId : String)
  | addChild
      (editSite : String)
      (parentId : String)
      (newId : String)
      (designation : Nat)
      (level : LevelKind)
      (concept : String)
      (bodyHasRequiredWord : Bool)
  | editNodeConcept
      (editSite : String)
      (targetId : String)
      (newConcept : String)
  | checkTextTarget
      (editSite : String)
      (targetId : String)
      (requiresActive : Bool)
  | updateRef
      (editSite : String)
      (ownerId : String)
      (refFromSite : String)
      (newTargetId : String)
      (newIntendedConcept : String)
  | removeRef
      (editSite : String)
      (ownerId : String)
      (refFromSite : String)
  | addRule (editSite : String) (rule : RuleCard)
  | deactivateRule (editSite : String) (ruleId : String)
  deriving DecidableEq, Repr

/-! ## 5. Pure Lookup and Amendment Application Helpers -/

def findNode? (nodes : List SectionNode) (nid : String) : Option SectionNode :=
  nodes.find? (fun n => n.id == nid)

def isNodeActive (nodes : List SectionNode) (nid : String) : Bool :=
  match findNode? nodes nid with
  | some n => n.active
  | none => false

def mapNodes (c : Corpus) (f : SectionNode -> SectionNode) : Corpus :=
  { c with nodes := c.nodes.map f }

def applySingleOp (c : Corpus) (op : AmendmentOp) : Corpus × List Finding :=
  match op with
  | .deleteNode editSite targetId =>
      match findNode? c.nodes targetId with
      | none =>
          (c, [{ kind := .danglingRef
               , site := editSite
               , provenance := .provedInLean
               , strength := .strong
               , ruleApplied := "spec/07:edit_target_exists" }])
      | some n =>
          if !n.active then
            (c, [{ kind := .danglingRef
                 , site := editSite
                 , provenance := .provedInLean
                 , strength := .strong
                 , ruleApplied := "spec/07:edit_target_active" }])
          else
            (mapNodes c (fun x => if x.id == targetId then { x with active := false } else x), [])
  | .addChild editSite parentId newId desig lvl concept hasWord =>
      let editFindings : List Finding :=
        (if !hasWord then
          [{ kind := .missingWord
           , site := editSite
           , provenance := .provedInLean
           , strength := .slip
           , ruleApplied := "spec/07:required_word_present" }]
        else [])
      match findNode? c.nodes parentId with
      | none =>
          (c, editFindings ++ [{ kind := .danglingRef
                               , site := editSite
                               , provenance := .provedInLean
                               , strength := .strong
                               , ruleApplied := "spec/07:parent_exists" }])
      | some p =>
          let levelFindings : List Finding :=
            match p.childLevel with
            | some expected =>
                if expected == lvl then []
                else [{ kind := .wrongLevelWord
                      , site := editSite
                      , provenance := .provedInLean
                      , strength := .strong
                      , ruleApplied := "spec/07:child_level_match" }]
            | none =>
                [{ kind := .wrongLevelWord
                 , site := editSite
                 , provenance := .provedInLean
                 , strength := .strong
                 , ruleApplied := "spec/07:parent_has_subdivisions" }]
          let newNode : SectionNode :=
            { id := newId
            , parentId := parentId
            , designation := desig
            , level := lvl
            , childLevel := none
            , concept := concept
            , active := true
            , bodyHasRequiredWord := hasWord
            , refs := [] }
          ({ c with nodes := c.nodes ++ [newNode] }, editFindings ++ levelFindings)
  | .editNodeConcept editSite targetId newConcept =>
      match findNode? c.nodes targetId with
      | none =>
          (c, [{ kind := .danglingRef
               , site := editSite
               , provenance := .provedInLean
               , strength := .strong
               , ruleApplied := "spec/07:edit_target_exists" }])
      | some n =>
          if !n.active then
            (c, [{ kind := .danglingRef
                 , site := editSite
                 , provenance := .provedInLean
                 , strength := .strong
                 , ruleApplied := "spec/07:edit_target_active" }])
          else
            (mapNodes c (fun x => if x.id == targetId then { x with concept := newConcept } else x), [])
  | .checkTextTarget editSite targetId requiresActive =>
      match findNode? c.nodes targetId with
      | none =>
          (c, [{ kind := .danglingRef
               , site := editSite
               , provenance := .provedInLean
               , strength := .strong
               , ruleApplied := "spec/07:text_target_exists" }])
      | some n =>
          if requiresActive && !n.active then
            (c, [{ kind := .danglingRef
                 , site := editSite
                 , provenance := .provedInLean
                 , strength := .strong
                 , ruleApplied := "spec/07:text_target_active" }])
          else (c, [])
  | .updateRef editSite ownerId refFromSite newTargetId newConcept =>
      match findNode? c.nodes ownerId with
      | none =>
          (c, [{ kind := .danglingRef
               , site := editSite
               , provenance := .provedInLean
               , strength := .strong
               , ruleApplied := "spec/07:ref_owner_exists" }])
      | some _ =>
          let upd (r : CrossRef) : CrossRef :=
            if r.fromSite == refFromSite then
              { r with targetId := newTargetId, intendedConcept := newConcept }
            else r
          (mapNodes c (fun x => if x.id == ownerId then { x with refs := x.refs.map upd } else x), [])
  | .removeRef editSite ownerId refFromSite =>
      match findNode? c.nodes ownerId with
      | none =>
          (c, [{ kind := .danglingRef
               , site := editSite
               , provenance := .provedInLean
               , strength := .strong
               , ruleApplied := "spec/07:ref_owner_exists" }])
      | some _ =>
          (mapNodes c (fun x =>
            if x.id == ownerId then
              { x with refs := x.refs.filter (fun r => r.fromSite != refFromSite) }
            else x), [])
  | .addRule _ rule =>
      ({ c with rules := c.rules ++ [rule] }, [])
  | .deactivateRule editSite rid =>
      if c.rules.any (fun r => r.ruleId == rid && r.active) then
        ({ c with rules := c.rules.map (fun r => if r.ruleId == rid then { r with active := false } else r) }, [])
      else
        (c, [{ kind := .danglingRef
             , site := editSite
             , provenance := .provedInLean
             , strength := .strong
             , ruleApplied := "spec/07:rule_target_exists" }])

def applyOps (c : Corpus) : List AmendmentOp -> Corpus × List Finding
  | [] => (c, [])
  | op :: rest =>
      let (c1, f1) := applySingleOp c op
      let (c2, f2) := applyOps c1 rest
      (c2, f1 ++ f2)

/-! ## 6. Whole-Corpus Post-Amendment Verification Checks -/

/-- Check every cross-reference emitted by active nodes for self-ref, dangling target, or silent repoint. -/
def lintRefs (nodes : List SectionNode) : List Finding :=
  let activeNodes := nodes.filter (fun n => n.active)
  activeNodes.flatMap (fun owner =>
    owner.refs.flatMap (fun r =>
      if r.targetId == owner.id then
        [{ kind := .selfReference
         , site := r.fromSite
         , provenance := .provedInLean
         , strength := .strong
         , ruleApplied := "spec/07:no_self_reference" }]
      else
        match findNode? nodes r.targetId with
        | none =>
            [{ kind := .danglingRef
             , site := r.fromSite
             , provenance := .provedInLean
             , strength := .strong
             , ruleApplied := "spec/07:ref_target_exists" }]
        | some tgt =>
            if !tgt.active then
              [{ kind := .danglingRef
               , site := r.fromSite
               , provenance := .provedInLean
               , strength := .strong
               , ruleApplied := "spec/07:ref_target_active" }]
            else if tgt.concept != r.intendedConcept then
              [{ kind := .wrongReference
               , site := r.fromSite
               , provenance := .provedInLean
               , strength := .strong
               , ruleApplied := "spec/07:ref_concept_preserved" }]
            else []))

def insertSortedNat (x : Nat) : List Nat -> List Nat
  | [] => [x]
  | y :: ys => if x <= y then x :: y :: ys else y :: insertSortedNat x ys

def sortNats : List Nat -> List Nat
  | [] => []
  | x :: xs => insertSortedNat x (sortNats xs)

def hasDupSorted : List Nat -> Bool
  | [] => false
  | [_] => false
  | a :: b :: rest => (a == b) || hasDupSorted (b :: rest)

def hasGapSorted : List Nat -> Bool
  | [] => false
  | [_] => false
  | a :: b :: rest => (b > a + 1) || hasGapSorted (b :: rest)

def uniqueStrings : List String -> List String
  | [] => []
  | x :: xs =>
      let tail := uniqueStrings xs
      if tail.contains x then tail else x :: tail

/-- Check sibling designations under every parent for duplicates and skipped numbers. -/
def lintDesignations (nodes : List SectionNode) : List Finding :=
  let activeChildren := nodes.filter (fun n => n.active && n.parentId != "" && n.designation > 0)
  let parents := uniqueStrings (activeChildren.map (fun n => n.parentId))
  parents.flatMap (fun pid =>
    let desigs := sortNats ((activeChildren.filter (fun n => n.parentId == pid)).map (fun n => n.designation))
    let fDup : List Finding :=
      if hasDupSorted desigs then
        [{ kind := .duplicateDesignation
         , site := pid
         , provenance := .provedInLean
         , strength := .strong
         , ruleApplied := "spec/07:unique_sibling_designation" }]
      else []
    let fGap : List Finding :=
      if hasGapSorted desigs then
        [{ kind := .designationGap
         , site := pid
         , provenance := .provedInLean
         , strength := .strong
         , ruleApplied := "spec/07:contiguous_sibling_designation" }]
      else []
    fDup ++ fGap)

def windowsOverlap (aFrom aUntil bFrom bUntil : Nat) : Bool :=
  aFrom <= bUntil && bFrom <= aUntil

def pairsOf {alpha : Type} : List alpha -> List (alpha × alpha)
  | [] => []
  | x :: xs => xs.map (fun y => (x, y)) ++ pairsOf xs

/-- Check active rules for vacuous guards, past-at-enactment deadlines, conflicting rules,
    conflicting definitions, and direct circular definitions. -/
def lintRules (rules : List RuleCard) (nowEpoch : Nat) : List Finding :=
  let active := rules.filter (fun r => r.active)
  let singleFindings : List Finding :=
    active.flatMap (fun r =>
      let fVac : List Finding :=
        if r.guardMin > r.guardMax || r.effectiveFrom > r.effectiveUntil then
          [{ kind := .vacuousCondition
           , site := r.ruleId
           , provenance := .provedInLean
           , strength := .strong
           , ruleApplied := "spec/07:non_vacuous_guard" }]
        else []
      let fPast : List Finding :=
        if r.effectiveUntil < nowEpoch then
          [{ kind := .pastAtEnactment
           , site := r.ruleId
           , provenance := .provedInLean
           , strength := .strong
           , ruleApplied := "spec/07:not_past_at_enactment" }]
        else []
      let fSelfDef : List Finding :=
        match r.dependsOnTerm with
        | some dep =>
            if r.kind == .definition && dep == r.termName && r.termName != "" then
              [{ kind := .circularDefinition
               , site := r.ruleId
               , provenance := .provedInLean
               , strength := .strong
               , ruleApplied := "spec/07:acyclic_definition" }]
            else []
        | none => []
      fVac ++ fPast ++ fSelfDef)
  let pairFindings : List Finding :=
    (pairsOf active).flatMap (fun (a, b) =>
      let fClash : List Finding :=
        if a.kind == b.kind && a.kind != .definition
           && a.scope == b.scope && a.subject == b.subject
           && a.value != b.value
           && windowsOverlap a.effectiveFrom a.effectiveUntil b.effectiveFrom b.effectiveUntil then
          [{ kind := .conflictingRules
           , site := a.ruleId ++ " vs " ++ b.ruleId
           , provenance := .provedInLean
           , strength := .strong
           , ruleApplied := "spec/07:no_overlapping_rule_conflict" }]
        else []
      let fDefClash : List Finding :=
        if a.kind == .definition && b.kind == .definition
           && a.scope == b.scope && a.termName == b.termName && a.termName != ""
           && a.defHash != b.defHash then
          [{ kind := .conflictingDefinitions
           , site := a.ruleId ++ " vs " ++ b.ruleId
           , provenance := .provedInLean
           , strength := .strong
           , ruleApplied := "spec/07:single_definition_in_scope" }]
        else []
      let fCycle2 : List Finding :=
        match a.dependsOnTerm, b.dependsOnTerm with
        | some depA, some depB =>
            if a.kind == .definition && b.kind == .definition
               && a.termName != "" && b.termName != ""
               && depA == b.termName && depB == a.termName then
              [{ kind := .circularDefinition
               , site := a.ruleId ++ " <-> " ++ b.ruleId
               , provenance := .provedInLean
               , strength := .strong
               , ruleApplied := "spec/07:acyclic_definition" }]
            else []
        | _, _ => []
      fClash ++ fDefClash ++ fCycle2)
  singleFindings ++ pairFindings

/-- Full pre-enactment amendment lint: apply edits to copy, then verify entire resulting corpus. -/
def lintAmendment (c : Corpus) (ops : List AmendmentOp) (nowEpoch : Nat) : List Finding :=
  let (post, editFindings) := applyOps c ops
  editFindings ++ lintRefs post.nodes ++ lintDesignations post.nodes ++ lintRules post.rules nowEpoch

/-! ## 7. Kernel-Checked Walkthrough 1: H.R. 930 (Original -> Faults; Revised -> []) -/

def hr930Base : Corpus :=
  { nodes :=
      [ { id := "ssa_223_a_2", parentId := "", designation := 0, level := .subsection
        , childLevel := some .subparagraph, concept := "entitlement_start_month"
        , active := true, bodyHasRequiredWord := true
        , refs := [{ fromSite := "§223(a)(2) last sentence"
                   , quotedText := "subparagraph (A) or (B) of such sentence"
                   , targetId := "ssa_223_a_2_A"
                   , intendedConcept := "first_month_wait" }] }
      , { id := "ssa_223_a_2_A", parentId := "ssa_223_a_2", designation := 1, level := .subparagraph
        , childLevel := none, concept := "first_month_wait"
        , active := true, bodyHasRequiredWord := true, refs := [] }
      , { id := "ssa_223_a_2_B", parentId := "ssa_223_a_2", designation := 2, level := .subparagraph
        , childLevel := none, concept := "second_month_wait"
        , active := true, bodyHasRequiredWord := true, refs := [] }
      , { id := "ssa_223_c_1_C_after", parentId := "ssa_223_c_1", designation := 3, level := .subparagraph
        , childLevel := none, concept := "blind_recent_work_exemption"
        , active := true, bodyHasRequiredWord := true, refs := [] }
      , { id := "ssa_223_c_2", parentId := "ssa_223_c", designation := 2, level := .paragraph
        , childLevel := none, concept := "waiting_period"
        , active := true, bodyHasRequiredWord := true, refs := [] }
      , { id := "rra_3_f_2", parentId := "", designation := 0, level := .section
        , childLevel := none, concept := "railroad_retirement_allowance"
        , active := true, bodyHasRequiredWord := true
        , refs := [{ fromSite := "RRA §3(f)(2) citing section 223(c)(2)"
                   , quotedText := "section 223(c)(2)"
                   , targetId := "ssa_223_c_2"
                   , intendedConcept := "waiting_period" }] }
      , { id := "ssa_1811", parentId := "", designation := 0, level := .section
        , childLevel := none, concept := "medicare_eligibility_single_sentence"
        , active := true, bodyHasRequiredWord := true, refs := [] }
      , { id := "ssa_1837", parentId := "", designation := 0, level := .section
        , childLevel := some .subsection, concept := "medicare_enrollment"
        , active := true, bodyHasRequiredWord := true, refs := [] }
      , { id := "ssa_1837_o", parentId := "ssa_1837", designation := 15, level := .subsection
        , childLevel := none, concept := "existing_subsection_o"
        , active := true, bodyHasRequiredWord := true, refs := [] }
      ]
  , rules := [] }

/-- Unpatched H.R. 930 ops exhibiting all 7 error classes from Lexifina's walkthrough. -/
def hr930OriginalOps : List AmendmentOp :=
  [ .deleteNode "§2(a)(1)(B)" "ssa_223_a_2_A"
  , .deleteNode "§2(a)(1)(B)" "ssa_223_a_2_B"
  , .deleteNode "§2(a)(2)(E)" "ssa_223_c_1_C_after"
  , .checkTextTarget "§2(a)(2)(F)" "ssa_223_c_1_C_after" true
  , .editNodeConcept "§2(d)" "ssa_223_c_2" "recent_work_test"
  , .addChild "§3(a)(2)(A)" "ssa_1811" "ssa_1811_4" 4 .paragraph "eligible_individuals" false
  , .addChild "§3(b)" "ssa_1837" "ssa_1837_o_dup" 15 .subsection "new_enrollment_period" true
  , .addRule "§2(b)(3)"
      { ruleId := "hr930_2b3_phaseout", kind := .duty, scope := "ssa_223", subject := "wait_months"
      , value := 1, effectiveFrom := 2029, effectiveUntil := 2029, guardMin := 0, guardMax := 65
      , termName := "", defHash := 0, dependsOnTerm := none, active := true }
  , .addRule "§2(c)"
      { ruleId := "hr930_2c_full_repeal", kind := .duty, scope := "ssa_223", subject := "wait_months"
      , value := 0, effectiveFrom := 2029, effectiveUntil := 2099, guardMin := 0, guardMax := 65
      , termName := "", defHash := 0, dependsOnTerm := none, active := true }
  ]

/-- Revised H.R. 930 ops fixing every finding: clean `[]` result. -/
def hr930RevisedOps : List AmendmentOp :=
  [ .removeRef "§2(a)(1)(B)_fix" "ssa_223_a_2" "§223(a)(2) last sentence"
  , .deleteNode "§2(a)(1)(B)" "ssa_223_a_2_A"
  , .deleteNode "§2(a)(1)(B)" "ssa_223_a_2_B"
  , .editNodeConcept "§2(d)" "ssa_223_c_2" "recent_work_test"
  , .updateRef "§2(d)_rra_fix" "rra_3_f_2" "RRA §3(f)(2) citing section 223(c)(2)"
      "ssa_223_c_2" "recent_work_test"
  , .addChild "§3(b)_fix" "ssa_1837" "ssa_1837_p" 16 .subsection "new_enrollment_period" true
  , .addRule "§2(b)(3)"
      { ruleId := "hr930_2b3_phaseout", kind := .duty, scope := "ssa_223", subject := "wait_months"
      , value := 1, effectiveFrom := 2029, effectiveUntil := 2029, guardMin := 0, guardMax := 65
      , termName := "", defHash := 0, dependsOnTerm := none, active := true }
  , .addRule "§2(c)_fix"
      { ruleId := "hr930_2c_full_repeal", kind := .duty, scope := "ssa_223", subject := "wait_months"
      , value := 0, effectiveFrom := 2030, effectiveUntil := 2099, guardMin := 0, guardMax := 65
      , termName := "", defHash := 0, dependsOnTerm := none, active := true }
  ]

theorem hr930_base_clean :
    lintAmendment hr930Base [] 2025 = [] := by
  decide

theorem hr930_original_has_expected_fault_kinds :
    (lintAmendment hr930Base hr930OriginalOps 2025).map (fun f => f.kind) =
      [ .danglingRef
      , .missingWord
      , .wrongLevelWord
      , .danglingRef
      , .wrongReference
      , .duplicateDesignation
      , .conflictingRules ] := by
  decide

theorem hr930_revised_clean :
    lintAmendment hr930Base hr930RevisedOps 2025 = [] := by
  decide

/-! ## 8. Kernel-Checked Walkthrough 2: Qwencoin Protocol Amendment -/

def qwencoinBase : Corpus :=
  { nodes :=
      [ { id := "spec_rails", parentId := "", designation := 0, level := .section
        , childLevel := some .subsection, concept := "rail_registry"
        , active := true, bodyHasRequiredWord := true, refs := [] }
      , { id := "rail_1", parentId := "spec_rails", designation := 1, level := .subsection
        , childLevel := none, concept := "dust_warrant"
        , active := true, bodyHasRequiredWord := true, refs := [] }
      , { id := "rail_2", parentId := "spec_rails", designation := 2, level := .subsection
        , childLevel := none, concept := "breach_warrant"
        , active := true, bodyHasRequiredWord := true, refs := [] }
      , { id := "seed_public_clearnet", parentId := "", designation := 0, level := .section
        , childLevel := none, concept := "clearnet_seed_v1"
        , active := true, bodyHasRequiredWord := true, refs := [] }
      , { id := "gate_position", parentId := "", designation := 0, level := .section
        , childLevel := none, concept := "position_transport_gate"
        , active := true, bodyHasRequiredWord := true
        , refs := [{ fromSite := "leanify/rails/gates.py -> CLEARNET_SEED_ADDR"
                   , quotedText := "CLEARNET_SEED_ADDR"
                   , targetId := "seed_public_clearnet"
                   , intendedConcept := "clearnet_seed_v1" }] }
      ]
  , rules :=
      [ { ruleId := "fee_rate_active", kind := .duty, scope := "rails/tools", subject := "fee_sat_vb"
        , value := 2, effectiveFrom := 1, effectiveUntil := 999999, guardMin := 1, guardMax := 100
        , termName := "", defHash := 0, dependsOnTerm := none, active := true } ] }

def qwencoinBrokenAmendment : List AmendmentOp :=
  [ -- Silent seed migration without updating gate_position's concept binding
    .editNodeConcept "SEEDS_migration" "seed_public_clearnet" "clearnet_seed_v2"
  , -- Adding rail rank 4 while skipping rank 3 -> designationGap
    .addChild "registry_add_rail4" "spec_rails" "rail_4" 4 .subsection "warrant_swap" true
  , -- Overlapping conflicting fee schedule + expired enactment deadline
    .addRule "fee_rate_override_broken"
      { ruleId := "fee_rate_override", kind := .duty, scope := "rails/tools", subject := "fee_sat_vb"
      , value := 5, effectiveFrom := 500, effectiveUntil := 1000, guardMin := 1, guardMax := 100
      , termName := "", defHash := 0, dependsOnTerm := none, active := true }
  , .addRule "expired_cutover"
      { ruleId := "cutover_deadline", kind := .duty, scope := "rails/tools", subject := "cutover"
      , value := 1, effectiveFrom := 10, effectiveUntil := 50, guardMin := 0, guardMax := 10
      , termName := "", defHash := 0, dependsOnTerm := none, active := true }
  ]

def qwencoinFixedAmendment : List AmendmentOp :=
  [ .editNodeConcept "SEEDS_migration" "seed_public_clearnet" "clearnet_seed_v2"
  , .updateRef "gates_seed_update" "gate_position"
      "leanify/rails/gates.py -> CLEARNET_SEED_ADDR" "seed_public_clearnet" "clearnet_seed_v2"
  , .addChild "registry_add_rail3" "spec_rails" "rail_3" 3 .subsection "engram_seal" true
  , .addChild "registry_add_rail4" "spec_rails" "rail_4" 4 .subsection "warrant_swap" true
  , .deactivateRule "retire_old_fee" "fee_rate_active"
  , .addRule "fee_rate_override_clean"
      { ruleId := "fee_rate_override", kind := .duty, scope := "rails/tools", subject := "fee_sat_vb"
      , value := 5, effectiveFrom := 500, effectiveUntil := 999999, guardMin := 1, guardMax := 100
      , termName := "", defHash := 0, dependsOnTerm := none, active := true }
  ]

theorem qwencoin_base_clean :
    lintAmendment qwencoinBase [] 100 = [] := by
  decide

theorem qwencoin_broken_amendment_caught :
    (lintAmendment qwencoinBase qwencoinBrokenAmendment 100).map (fun f => f.kind) =
      [ .wrongReference
      , .designationGap
      , .pastAtEnactment
      , .conflictingRules ] := by
  decide

theorem qwencoin_fixed_amendment_clean :
    lintAmendment qwencoinBase qwencoinFixedAmendment 100 = [] := by
  decide

end Leanify.Lint
