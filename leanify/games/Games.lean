/-
Umbrella module for the Leanify Games, Positions, and Channels package
(Spec 03 through Spec 06, Workstream 6.5).

Importing `Games` exports the entire verified theory, executable checker,
untrusted finders, host proof, pure Lean SHA-256 game commitments,
and classic game certificates verified by the Lean kernel (standard kernel
foundations only; pure kernel reduction without compiler trust).
-/

import Sha256
import Core
import Channels
import Positions
import Checker

namespace Leanify.Games

/-! ## Classic Game Certificates Verified via Host Proof -/

/-- Prisoner's Dilemma: action 0 = Cooperate, action 1 = Defect.
    `(Defect, Defect) = [1, 1]` is Dominant, hence PureNash, hence BestReply. -/
def prisonersDilemma : Game :=
  { numPlayers := 2
  , actions := [2, 2]
  , payoffs := [3, 3,  0, 5,  5, 0,  1, 1] }

theorem pd_defect_dominant :
    Equilibrium .dominant prisonersDilemma (.pure [1, 1]) :=
  (check_iff_equilibrium prisonersDilemma (.pure [1, 1]) .dominant).1 (by decide)

theorem pd_defect_pureNash :
    Equilibrium .pureNash prisonersDilemma (.pure [1, 1]) :=
  dominant_implies_pureNash pd_defect_dominant

theorem pd_defect_bestReply_p0 :
    Equilibrium (.bestReply 0 [1, 1]) prisonersDilemma (.pure [1, 1]) :=
  pureNash_implies_bestReply pd_defect_pureNash 0 (by decide)

/-- Stag Hunt: action 0 = Stag, action 1 = Hare. Both `[0, 0]` and `[1, 1]` are PureNash. -/
def stagHunt : Game :=
  { numPlayers := 2
  , actions := [2, 2]
  , payoffs := [4, 4,  0, 3,  3, 0,  2, 2] }

theorem stagHunt_stag_pureNash :
    Equilibrium .pureNash stagHunt (.pure [0, 0]) :=
  (check_iff_equilibrium stagHunt (.pure [0, 0]) .pureNash).1 (by decide)

theorem stagHunt_hare_pureNash :
    Equilibrium .pureNash stagHunt (.pure [1, 1]) :=
  (check_iff_equilibrium stagHunt (.pure [1, 1]) .pureNash).1 (by decide)

/-- Certified live position on Tor using Prisoner's Dilemma (Hold = action 0 in Hold-game). -/
def holdOptGame : Game :=
  { numPlayers := 2
  , actions := [2, 2]
  , payoffs := [5, 5,  4, 2,  2, 4,  1, 1] }

theorem holdOpt_hold_dominant :
    Equilibrium .dominant holdOptGame (.pure [0, 0]) :=
  (check_iff_equilibrium holdOptGame (.pure [0, 0]) .dominant).1 (by decide)

/-- Example certified `Position.live` carrying explicit Tor channel, Qwencoin bonded collapse,
    `hold` intensity, `closedHand` info set, and `onchain` enforceability. -/
def exampleLivePosition : Position :=
  Position.live
    holdOptGame
    (.pure [0, 0])
    .dominant
    holdOpt_hold_dominant
    0
    rfl
    { channel := Channel.defaultTor .txGossip
    , collapse := Collapse.qwencoinBonded
    , intensity := .hold
    , infoSet := .closedHand
    , enforceability := .onchain }
    rfl

end Leanify.Games
