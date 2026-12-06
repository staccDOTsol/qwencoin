/-
Standalone Lean 4 CLI evaluator for cross-checking 500+ vectors directly through
`Leanify.Games.check`, `findPureNash`, `findMixedNash`, and `gameHashHex`.
Not imported by `Games.lean`.

Input format (one vector per line, tab-separated):
  CHECK\tnumPlayers\ta0,a1\tp0,p1,...\tstrengthKind\tstrengthArgs\tprofKind\tprofArgs
  FIND_PURE\tnumPlayers\ta0,a1\tp0,p1,...
  FIND_MIXED\tnumPlayers\ta0,a1\tp0,p1,...\tmaxK

Output format (one result per line):
  <idx>\t<hashHex>\t<verdict>
-/

import Games

open Leanify.Games

def parseNatList (s : String) : List Nat :=
  if s.isEmpty then []
  else (s.splitOn ",").map fun tok => tok.toNat!

def parseRatTok (s : String) : Rat :=
  match s.splitOn "/" with
  | [n] => (n.toInt! : Rat)
  | [n, d] => mkRat n.toInt! d.toNat!
  | _ => 0

def parseRatList (s : String) : List Rat :=
  if s.isEmpty then []
  else (s.splitOn ",").map parseRatTok

def formatRat (q : Rat) : String :=
  s!"{q.num}/{q.den}"

def evalLine (idx : Nat) (line : String) : String :=
  let parts := line.splitOn "\t"
  match parts with
  | "CHECK" :: npS :: actS :: payS :: sk :: sa :: pk :: pa :: _ =>
    let G : Game :=
      { numPlayers := npS.toNat!
      , actions := parseNatList actS
      , payoffs := parseRatList payS }
    let h := gameHashHex G
    let strength : Strength :=
      match sk with
      | "best_reply" =>
        match sa.splitOn ":" with
        | [pS, oppS] => .bestReply pS.toNat! (parseNatList oppS)
        | _ => .bestReply 0 []
      | "dominant" => .dominant
      | "pure_nash" => .pureNash
      | "mixed_nash" => .mixedNash sa.toNat!
      | _ => .pureNash
    let prof : Profile :=
      match pk with
      | "pure" => .pure (parseNatList pa)
      | "mixed" =>
        match pa.splitOn ";" with
        | [xS, yS] => .mixed (parseRatList xS) (parseRatList yS)
        | _ => .mixed [] []
      | _ => .pure []
    let ok := check G prof strength
    let v := if ok then "ACCEPT" else "REJECT"
    s!"{idx}\t{h}\t{v}"
  | "FIND_PURE" :: npS :: actS :: payS :: _ =>
    let G : Game :=
      { numPlayers := npS.toNat!
      , actions := parseNatList actS
      , payoffs := parseRatList payS }
    let h := gameHashHex G
    match findPureNash G with
    | some prof =>
      let ps := String.intercalate "," (prof.map toString)
      s!"{idx}\t{h}\tFOUND:{ps}"
    | none => s!"{idx}\t{h}\tNONE"
  | "FIND_MIXED" :: npS :: actS :: payS :: kS :: _ =>
    let G : Game :=
      { numPlayers := npS.toNat!
      , actions := parseNatList actS
      , payoffs := parseRatList payS }
    let h := gameHashHex G
    match findMixedNash G kS.toNat! with
    | some (x, y) =>
      let xs := String.intercalate "," (x.map formatRat)
      let ys := String.intercalate "," (y.map formatRat)
      s!"{idx}\t{h}\tFOUND:{xs};{ys}"
    | none => s!"{idx}\t{h}\tNONE"
  | _ => s!"{idx}\tERR\tMALFORMED"

def main (args : List String) : IO Unit := do
  let path := args.head!
  let content ← IO.FS.readFile path
  let lines := (content.splitOn "\n").filter (fun l => !l.isEmpty)
  let mut i := 0
  for l in lines do
    IO.println (evalLine i l)
    i := i + 1
