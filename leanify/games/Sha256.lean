/-
Pure Lean 4 SHA-256 over `List UInt8` (core Lean v4.36.0 only).
Produces a 32-byte digest (`List UInt8`) and lowercase hex string,
used to commit canonical game encodings and script trees inside Lean terms.
Uses O(1) list-head indexing so kernel reduction is fast in both Lean and `lk`.
-/

namespace Leanify.Games.Sha256

/-- Rotate a 32-bit word right by `n` bits (`0 < n < 32`). -/
def rotr32 (x : UInt32) (n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

/-- Big-endian 32-bit word from 4 bytes. -/
def readBE32 (b0 b1 b2 b3 : UInt8) : UInt32 :=
  (b0.toUInt32 <<< 24) ||| (b1.toUInt32 <<< 16) ||| (b2.toUInt32 <<< 8) ||| b3.toUInt32

/-- Serialize a 32-bit word into 4 big-endian bytes. -/
def writeBE32 (w : UInt32) : List UInt8 :=
  [ ((w >>> 24) &&& 0xFF).toUInt8
  , ((w >>> 16) &&& 0xFF).toUInt8
  , ((w >>> 8)  &&& 0xFF).toUInt8
  , (w          &&& 0xFF).toUInt8 ]

/-- Serialize a 64-bit word into 8 big-endian bytes. -/
def writeBE64 (w : UInt64) : List UInt8 :=
  writeBE32 ((w >>> 32).toUInt32) ++ writeBE32 (w.toUInt32)

/-- SHA-256 round constants (FIPS 180-4, fractional parts of cube roots of first 64 primes). -/
def roundConsts : List UInt32 :=
  [ 1116352408, 1899447441, 3049323471, 3921009573
  ,  961987163, 1508970993, 2453635748, 2870763221
  , 3624381080,  310598401,  607225278, 1426881987
  , 1925078388, 2162078206, 2614888103, 3248222580
  , 3835390401, 4022224774,  264347078,  604807628
  ,  770255983, 1249150122, 1555081692, 1996064986
  , 2554220882, 2821834349, 2952996808, 3210313671
  , 3336571891, 3584528711,  113926993,  338241895
  ,  666307205,  773529912, 1294757372, 1396182291
  , 1695183700, 1986661051, 2177026350, 2456956037
  , 2730485921, 2820302411, 3259730800, 3345764771
  , 3516065817, 3600352804, 4094571909,  275423344
  ,  430227734,  506948616,  659060556,  883997877
  ,  958139571, 1322822218, 1537002063, 1747873779
  , 1955562222, 2024104815, 2227730452, 2361852424
  , 2428436474, 2756734187, 3204031479, 3329325298 ]

/-- Initial hash values H0..H7 (FIPS 180-4, fractional parts of square roots of first 8 primes). -/
structure State where
  h0 : UInt32
  h1 : UInt32
  h2 : UInt32
  h3 : UInt32
  h4 : UInt32
  h5 : UInt32
  h6 : UInt32
  h7 : UInt32
  deriving DecidableEq, Repr

def initState : State :=
  { h0 := 1779033703
  , h1 := 3144134277
  , h2 := 1013904242
  , h3 := 2773480762
  , h4 := 1359893119
  , h5 := 2600822924
  , h6 :=  528734635
  , h7 := 1541459225 }

/-- Parse 64 bytes into 16 big-endian 32-bit words, returned in reverse order (`w15 :: ... :: w0`). -/
def parseWords16Rev (blk : List UInt8) : List UInt32 :=
  go blk [] 16
where
  go : List UInt8 → List UInt32 → Nat → List UInt32
  | _, acc, 0 => acc
  | b0 :: b1 :: b2 :: b3 :: rest, acc, n + 1 =>
    go rest (readBE32 b0 b1 b2 b3 :: acc) n
  | _, acc, n + 1 =>
    go [] (0 :: acc) n

/-- Lookup element `idx` in a list with default `0`. -/
def listGetD32 : List UInt32 → Nat → UInt32
  | [], _ => 0
  | x :: _, 0 => x
  | _ :: xs, n + 1 => listGetD32 xs n

/-- Expand reversed 16-word schedule to forward 64-word schedule. -/
def expandSchedule (w16Rev : List UInt32) : List UInt32 :=
  (go w16Rev 48).reverse
where
  go (revW : List UInt32) : Nat → List UInt32
  | 0 => revW
  | fuel + 1 =>
    let w2  := listGetD32 revW 1
    let w7  := listGetD32 revW 6
    let w15 := listGetD32 revW 14
    let w16 := listGetD32 revW 15
    let s0  := (rotr32 w15 7) ^^^ (rotr32 w15 18) ^^^ (w15 >>> 3)
    let s1  := (rotr32 w2 17) ^^^ (rotr32 w2 19)  ^^^ (w2 >>> 10)
    let wi  := w16 + s0 + w7 + s1
    go (wi :: revW) fuel

/-- Single SHA-256 compression round. -/
def compressRound (st : State) (ki wi : UInt32) : State :=
  let s1 := (rotr32 st.h4 6) ^^^ (rotr32 st.h4 11) ^^^ (rotr32 st.h4 25)
  let ch := (st.h4 &&& st.h5) ^^^ ((~~~st.h4) &&& st.h6)
  let t1 := st.h7 + s1 + ch + ki + wi
  let s0 := (rotr32 st.h0 2) ^^^ (rotr32 st.h0 13) ^^^ (rotr32 st.h0 22)
  let mj := (st.h0 &&& st.h1) ^^^ (st.h0 &&& st.h2) ^^^ (st.h1 &&& st.h2)
  let t2 := s0 + mj
  { h0 := t1 + t2
  , h1 := st.h0
  , h2 := st.h1
  , h3 := st.h2
  , h4 := st.h3 + t1
  , h5 := st.h4
  , h6 := st.h5
  , h7 := st.h6 }

/-- Run all compression rounds along the paired `(K, W)` lists. -/
def runRounds : State → List UInt32 → List UInt32 → State
  | st, ki :: ks, wi :: ws => runRounds (compressRound st ki wi) ks ws
  | st, _, _ => st

/-- Compress one 64-byte block into the running SHA-256 state. -/
def compressBlock (st : State) (blk : List UInt8) : State :=
  let w := expandSchedule (parseWords16Rev blk)
  let fin := runRounds st roundConsts w
  { h0 := st.h0 + fin.h0
  , h1 := st.h1 + fin.h1
  , h2 := st.h2 + fin.h2
  , h3 := st.h3 + fin.h3
  , h4 := st.h4 + fin.h4
  , h5 := st.h5 + fin.h5
  , h6 := st.h6 + fin.h6
  , h7 := st.h7 + fin.h7 }

/-- FIPS 180-4 padding to a multiple of 64 bytes. -/
def padMessage (msg : List UInt8) : List UInt8 :=
  let bitLen : UInt64 := (msg.length.toUInt64) * 8
  let rem := (msg.length + 1) % 64
  let zeros := if rem <= 56 then 56 - rem else 120 - rem
  msg ++ [0x80] ++ List.replicate zeros 0 ++ writeBE64 bitLen

/-- Split padded byte list into 64-byte chunks and compress sequentially. -/
def compressAll (st : State) (bytes : List UInt8) : State :=
  go st bytes (bytes.length / 64 + 1)
where
  go (cur : State) (bs : List UInt8) : Nat → State
  | 0 => cur
  | fuel + 1 =>
    match bs with
    | [] => cur
    | _ =>
      let blk := bs.take 64
      let rest := bs.drop 64
      go (compressBlock cur blk) rest fuel

/-- 32-byte digest type. -/
abbrev Digest := List UInt8

/-- Compute SHA-256 digest (32 bytes) of a byte list. -/
def sha256 (msg : List UInt8) : Digest :=
  let st := compressAll initState (padMessage msg)
  writeBE32 st.h0 ++ writeBE32 st.h1 ++ writeBE32 st.h2 ++ writeBE32 st.h3 ++
  writeBE32 st.h4 ++ writeBE32 st.h5 ++ writeBE32 st.h6 ++ writeBE32 st.h7

/-- Lowercase hex character for a nibble `0..15`. -/
def hexNibble (n : UInt8) : Char :=
  let k := (n &&& 0x0F).toNat
  if k < 10 then Char.ofNat (48 + k) else Char.ofNat (87 + k)

/-- Format a byte list as a lowercase hex string. -/
def toHex (bs : List UInt8) : String :=
  String.ofList (bs.flatMap fun (b : UInt8) => [hexNibble (b >>> 4), hexNibble b])

/-- Compute SHA-256 hex string of a byte list. -/
def sha256Hex (msg : List UInt8) : String :=
  toHex (sha256 msg)

/-- Big-endian unsigned minimal bytes for a natural number (`0` encodes as `[]`). -/
def natToBEBytes (n : Nat) : List UInt8 :=
  go n [] (n.log2 / 8 + 2)
where
  go (k : Nat) (acc : List UInt8) : Nat → List UInt8
  | 0 => acc
  | fuel + 1 =>
    if k == 0 then acc
    else go (k / 256) ((k % 256).toUInt8 :: acc) fuel

/-- Encode a `Nat` as 4-byte big-endian `u32`. -/
def encodeU32 (n : Nat) : List UInt8 :=
  writeBE32 (UInt32.ofNat n)

/-- Encode a byte slice with a 4-byte length prefix. -/
def encodeBytes (bs : List UInt8) : List UInt8 :=
  encodeU32 bs.length ++ bs

/-- Encode an ASCII/UTF-8 string with a 4-byte length prefix. -/
def encodeString (s : String) : List UInt8 :=
  encodeBytes s.toUTF8.toList

/-- Canonical encoding of a `Rat`:
    sign byte (0 if num >= 0, 1 if num < 0),
    u32 byte-length + minimal BE bytes of |num|,
    u32 byte-length + minimal BE bytes of den.
    Because `Rat` stores reduced fractions with `den > 0` and `gcd(|num|, den) = 1`,
    equal `Rat` values have identical canonical encodings. -/
def encodeRat (q : Rat) : List UInt8 :=
  let sgn : UInt8 := if q.num < 0 then 1 else 0
  let numBytes := natToBEBytes q.num.natAbs
  let denBytes := natToBEBytes q.den
  sgn :: encodeBytes numBytes ++ encodeBytes denBytes

set_option maxRecDepth 4096 in
/-- Self-check: SHA-256 of empty input matches the FIPS 180-4 test vector. -/
theorem sha256_empty :
    sha256 [] =
      [ 0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14
      , 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24
      , 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c
      , 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55 ] := by
  rfl

set_option maxRecDepth 4096 in
/-- Self-check: SHA-256 of `"abc"` matches the FIPS 180-4 test vector. -/
theorem sha256_abc :
    sha256 [0x61, 0x62, 0x63] =
      [ 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea
      , 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23
      , 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c
      , 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad ] := by
  rfl

end Leanify.Games.Sha256
