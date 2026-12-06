/-
  leanify/solana/EvalVectors.lean — Lean 4 executable vector harness for all three Solana slices.

  Imports Fee, Lamport, Sbpf and evaluates BOTH circuit_step and spec_step on the binary vector
  files produced by leanify/solana/ref-rs/, asserting runtime agreement and emitting canonical
  lines byte-for-byte identical to Rust, Native C, and QEMU-RV32.
-/
import Fee
import Lamport
import Sbpf

namespace Leanify.Solana.Eval

-- ---------------------------------------------------------------------------
-- SHA-256 (FIPS 180-4) for IO warrant hash verification
-- ---------------------------------------------------------------------------

private def shaK : Array UInt32 := #[
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

private def ror32 (x : UInt32) (r : UInt32) : UInt32 :=
  (x >>> r) ||| (x <<< (32 - r))

private def sha256Hex (data : ByteArray) : String := Id.run do
  let bitLen : UInt64 := (data.size.toUInt64) * 8
  let mut msg := data
  msg := msg.push 0x80
  while (msg.size % 64) != 56 do
    msg := msg.push 0
  for i in [:8] do
    let shift := (56 - 8 * i).toUInt64
    msg := msg.push ((bitLen >>> shift) &&& 0xff).toUInt8
  let mut h0 : UInt32 := 0x6a09e667
  let mut h1 : UInt32 := 0xbb67ae85
  let mut h2 : UInt32 := 0x3c6ef372
  let mut h3 : UInt32 := 0xa54ff53a
  let mut h4 : UInt32 := 0x510e527f
  let mut h5 : UInt32 := 0x9b05688c
  let mut h6 : UInt32 := 0x1f83d9ab
  let mut h7 : UInt32 := 0x5be0cd19
  let blocks := msg.size / 64
  for blk in [:blocks] do
    let off := blk * 64
    let mut w : Array UInt32 := Array.replicate 64 0
    for i in [:16] do
      let p := off + 4 * i
      let v := ((msg.get! p).toUInt32 <<< 24) |||
               ((msg.get! (p + 1)).toUInt32 <<< 16) |||
               ((msg.get! (p + 2)).toUInt32 <<< 8) |||
               (msg.get! (p + 3)).toUInt32
      w := w.set! i v
    for i in [16:64] do
      let w15 := w[i - 15]!
      let w2 := w[i - 2]!
      let s0 := (ror32 w15 7) ^^^ (ror32 w15 18) ^^^ (w15 >>> 3)
      let s1 := (ror32 w2 17) ^^^ (ror32 w2 19) ^^^ (w2 >>> 10)
      w := w.set! i (w[i - 16]! + s0 + w[i - 7]! + s1)
    let mut a := h0; let mut b := h1; let mut c := h2; let mut d := h3
    let mut e := h4; let mut f := h5; let mut g := h6; let mut h := h7
    for i in [:64] do
      let s1 := (ror32 e 6) ^^^ (ror32 e 11) ^^^ (ror32 e 25)
      let ch := (e &&& f) ^^^ ((~~~e) &&& g)
      let t1 := h + s1 + ch + shaK[i]! + w[i]!
      let s0 := (ror32 a 2) ^^^ (ror32 a 13) ^^^ (ror32 a 22)
      let maj := (a &&& b) ^^^ (a &&& c) ^^^ (b &&& c)
      let t2 := s0 + maj
      h := g; g := f; f := e; e := d + t1
      d := c; c := b; b := a; a := t1 + t2
    h0 := h0 + a; h1 := h1 + b; h2 := h2 + c; h3 := h3 + d
    h4 := h4 + e; h5 := h5 + f; h6 := h6 + g; h7 := h7 + h
  let hexDigit (n : UInt32) : Char :=
    if n < 10 then Char.ofNat (48 + n.toNat) else Char.ofNat (87 + n.toNat)
  let fmt32 (x : UInt32) : String := Id.run do
    let mut s := ""
    for i in [:8] do
      let sh := (28 - 4 * i).toUInt32
      s := s.push (hexDigit ((x >>> sh) &&& 0xf))
    return s
  return fmt32 h0 ++ fmt32 h1 ++ fmt32 h2 ++ fmt32 h3 ++
         fmt32 h4 ++ fmt32 h5 ++ fmt32 h6 ++ fmt32 h7

private def hexDigit64 (n : UInt64) : Char :=
  if n < 10 then Char.ofNat (48 + n.toNat) else Char.ofNat (87 + n.toNat)

private def fmtU64Hex (x : UInt64) : String := Id.run do
  let mut s := ""
  for i in [:16] do
    let sh := (60 - 4 * i).toUInt64
    s := s.push (hexDigit64 ((x >>> sh) &&& 0xf))
  return s

private def fmtU8Hex (b : UInt8) : String :=
  let hi := hexDigit64 ((b >>> 4).toUInt64 &&& 0xf)
  let lo := hexDigit64 (b.toUInt64 &&& 0xf)
  String.ofList [hi, lo]

private def rdU32LE (ba : ByteArray) (off : Nat) : UInt32 :=
  (ba.get! off).toUInt32 |||
  ((ba.get! (off + 1)).toUInt32 <<< 8) |||
  ((ba.get! (off + 2)).toUInt32 <<< 16) |||
  ((ba.get! (off + 3)).toUInt32 <<< 24)

private def rdU64LE (ba : ByteArray) (off : Nat) : UInt64 :=
  (rdU32LE ba off).toUInt64 ||| ((rdU32LE ba (off + 4)).toUInt64 <<< 32)

private def readVectors (path : System.FilePath) : IO (Array ByteArray) := do
  let buf ← IO.FS.readBinFile path
  let count := (rdU32LE buf 0).toNat
  let mut pos := 4
  let mut out : Array ByteArray := Array.mkEmpty count
  for _ in [:count] do
    let len := (rdU32LE buf pos).toNat
    pos := pos + 4
    out := out.push (buf.extract pos (pos + len))
    pos := pos + len
  return out

private def evalSbpfOne (buf : ByteArray) : IO String := do
  let hash := sha256Hex buf
  let mut regs : List UInt64 := []
  for i in [:12] do
    regs := regs ++ [rdU64LE buf (i * 8)]
  let due := rdU64LE buf 96
  let meter := rdU64LE buf 104
  let mut prog : List UInt8 := []
  for i in [:16] do
    prog := prog ++ [buf.get! (112 + i)]
  let mut mem : List UInt8 := []
  for i in [:64] do
    mem := mem ++ [buf.get! (128 + i)]
  let st : Leanify.Solana.Sbpf.SbpfState := {
    regs := regs, dueInsnCount := due, instructionMeter := meter, prog := prog, mem := mem
  }
  let rCirc := Leanify.Solana.Sbpf.circuit_step st
  let rSpec := Leanify.Solana.Sbpf.spec_step st
  if rCirc != rSpec then
    throw <| IO.userError "BUG: Sbpf circuit_step != spec_step at runtime!"
  let mut regsHex := ""
  for r in rCirc.regs do
    regsHex := regsHex ++ fmtU64Hex r
  let mut memHex := ""
  for b in rCirc.mem do
    memHex := memHex ++ fmtU8Hex b
  return s!"sbpf sha256={hash} st={rCirc.status.toNat} err={rCirc.errCode.toNat} ret={fmtU64Hex rCirc.retVal} regs={regsHex} mem={memHex}"

private def evalFeeOne (buf : ByteArray) : IO String := do
  let hash := sha256Hex buf
  let inp : Leanify.Solana.Fee.FeeInput := {
    numTxSigs        := rdU64LE buf 0
    numEd25519Sigs   := rdU64LE buf 8
    numSecp256k1Sigs := rdU64LE buf 16
    numSecp256r1Sigs := rdU64LE buf 24
    lamportsPerSig   := rdU64LE buf 32
    computeUnitPrice := rdU64LE buf 40
    computeUnitLimit := rdU32LE buf 48
  }
  let rCirc := Leanify.Solana.Fee.circuit_step inp
  let rSpec := Leanify.Solana.Fee.spec_step inp
  if rCirc != rSpec then
    throw <| IO.userError "BUG: Fee circuit_step != spec_step at runtime!"
  return s!"fee sha256={hash} sig={rCirc.sigFee.toNat} prio={rCirc.prioFee.toNat} total={rCirc.totalFee.toNat}"

private def evalLamportOne (buf : ByteArray) : IO String := do
  let hash := sha256Hex buf
  let n := (rdU32LE buf 0).toNat
  let mut pre : List UInt64 := []
  let mut post : List UInt64 := []
  for i in [:n] do
    pre := pre ++ [rdU64LE buf (4 + i * 8)]
    post := post ++ [rdU64LE buf (4 + n * 8 + i * 8)]
  let inp : Leanify.Solana.Lamport.LamportInput := { pre := pre, post := post }
  let rCirc := Leanify.Solana.Lamport.circuit_step inp
  let rSpec := Leanify.Solana.Lamport.spec_step inp
  if rCirc != rSpec then
    throw <| IO.userError "BUG: Lamport circuit_step != spec_step at runtime!"
  let okNum := if rCirc.conserved then 1 else 0
  return s!"lamport sha256={hash} ok={okNum} pre={fmtU64Hex rCirc.preHi}{fmtU64Hex rCirc.preLo} post={fmtU64Hex rCirc.postHi}{fmtU64Hex rCirc.postLo}"

end Leanify.Solana.Eval

def main (args : List String) : IO UInt32 := do
  match args with
  | [slice, path, outPath] =>
    let vecs ← Leanify.Solana.Eval.readVectors path
    let h ← IO.FS.Handle.mk outPath .write
    for v in vecs do
      let line ← match slice with
        | "sbpf"    => Leanify.Solana.Eval.evalSbpfOne v
        | "fee"     => Leanify.Solana.Eval.evalFeeOne v
        | "lamport" => Leanify.Solana.Eval.evalLamportOne v
        | other     => throw <| IO.userError s!"unknown slice: {other}"
      h.putStrLn line
    h.flush
    return 0
  | _ =>
    IO.eprintln "usage: eval_vectors <sbpf|fee|lamport> <vectors.bin> <out.txt>"
    return 2
