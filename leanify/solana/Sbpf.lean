/-
  leanify/solana/Sbpf.lean — sBPF Legacy (V0) instruction step slice (Workstream 6.3, spec/02 §5)

  Pinned reference crate & semantics:
    - solana-sbpf 0.29.0, SBPFVersion::V0 (legacy format), Interpreter::step (src/interpreter.rs)
    - EbpfError #[repr(u64)] discriminants (src/error.rs)
    - MemoryMapping bounds & StackAccessViolation classification (src/memory_region.rs)

  Covers:
    - LDDW (0x18)
    - LDX B/H/W/DW (0x71, 0x69, 0x61, 0x79)
    - ST  B/H/W/DW (0x72, 0x6a, 0x62, 0x7a)
    - STX B/H/W/DW (0x73, 0x6b, 0x63, 0x7b)
    - ALU32 (all 27 V0 opcodes incl. V0 sign-extension on ADD32/SUB32/MUL32, LE, BE)
    - ALU64 (all 25 V0 opcodes)
    - JMP64 (all 23 opcodes)
    - EXIT  (0x95, call_depth = 0)
    - Exact EbpfError discriminants: DivideByZero(4), ExecutionOverrun(6),
      ExceededMaxInstructions(8), AccessViolation(11), StackAccessViolation(12),
      InvalidInstruction(13), UnsupportedInstruction(14), VerifierError(16).

  Defines:
    - spec_step:    documented semantics using mathematical Int / Int.ediv / Int.tdiv / Nat bounds
    - circuit_step: exact transcription of leanify/fw/steps/solana/sbpf_step.h
                    (unsigned bit-twiddling, XOR sign-flip compare, range check, mask shifts)
    - theorem circuit_step_eq_spec_step : circuit_step = spec_step
-/

namespace Leanify.Solana.Sbpf

def MM_BYTECODE_START : UInt64 := 0x100000000
def MM_STACK_START_NAT : Nat   := 0x200000000
def MM_STACK_LO : UInt64       := 0x1ffffe001 -- MM_STACK_START - 8191
def MM_STACK_HI : UInt64       := 0x200040fff -- MM_STACK_START + 65*4096 - 1
def MM_INPUT_START : UInt64    := 0x400000000

def PROG_LEN : Nat   := 16
def PROG_INSNS : Nat := 2
def MEM_LEN : Nat    := 64

def ST_OK : UInt8   := 0
def ST_HALT : UInt8 := 1
def ST_ERR : UInt8  := 2

def ERR_NONE : UInt64               := 0
def ERR_DIVIDE_BY_ZERO : UInt64     := 4
def ERR_EXECUTION_OVERRUN : UInt64  := 6
def ERR_EXCEEDED_MAX_INSNS : UInt64 := 8
def ERR_ACCESS_VIOLATION : UInt64   := 11
def ERR_STACK_ACCESS_VIOL : UInt64  := 12
def ERR_INVALID_INSN : UInt64       := 13
def ERR_UNSUPPORTED_INSN : UInt64   := 14
def ERR_VERIFIER : UInt64           := 16

structure SbpfState where
  regs            : List UInt64 -- 12 elements: r0..r10, r11 = pc
  dueInsnCount    : UInt64
  instructionMeter : UInt64
  prog            : List UInt8  -- 16 bytes (2 instruction slots)
  mem             : List UInt8  -- 64 bytes (RW input region)
  deriving Repr, DecidableEq

structure SbpfResult where
  status  : UInt8
  errCode : UInt64
  retVal  : UInt64
  regs    : List UInt64
  mem     : List UInt8
  deriving Repr, DecidableEq

-- ===========================================================================
-- Shared little-endian byte & list access helpers
-- ===========================================================================

def getReg (regs : List UInt64) (i : Nat) : UInt64 := regs.getD i 0
def setReg (regs : List UInt64) (i : Nat) (v : UInt64) : List UInt64 := regs.set i v
def getByte (bs : List UInt8) (i : Nat) : UInt8 := bs.getD i 0

def rdU16LE (bs : List UInt8) (off : Nat) : UInt16 :=
  (getByte bs off).toUInt16 ||| ((getByte bs (off + 1)).toUInt16 <<< 8)

def rdU32LE (bs : List UInt8) (off : Nat) : UInt32 :=
  (getByte bs off).toUInt32 |||
  ((getByte bs (off + 1)).toUInt32 <<< 8) |||
  ((getByte bs (off + 2)).toUInt32 <<< 16) |||
  ((getByte bs (off + 3)).toUInt32 <<< 24)

def rdU64LE (bs : List UInt8) (off : Nat) : UInt64 :=
  (rdU32LE bs off).toUInt64 ||| ((rdU32LE bs (off + 4)).toUInt64 <<< 32)

def wrBytesLE (bs : List UInt8) (off : Nat) (w : Nat) (v : UInt64) : List UInt8 :=
  match w with
  | 1 => bs.set off (v &&& 0xff).toUInt8
  | 2 => (bs.set off (v &&& 0xff).toUInt8).set (off + 1) ((v >>> 8) &&& 0xff).toUInt8
  | 4 =>
    let b0 := bs.set off (v &&& 0xff).toUInt8
    let b1 := b0.set (off + 1) ((v >>> 8) &&& 0xff).toUInt8
    let b2 := b1.set (off + 2) ((v >>> 16) &&& 0xff).toUInt8
    b2.set (off + 3) ((v >>> 24) &&& 0xff).toUInt8
  | _ =>
    let b0 := bs.set off (v &&& 0xff).toUInt8
    let b1 := b0.set (off + 1) ((v >>> 8) &&& 0xff).toUInt8
    let b2 := b1.set (off + 2) ((v >>> 16) &&& 0xff).toUInt8
    let b3 := b2.set (off + 3) ((v >>> 24) &&& 0xff).toUInt8
    let b4 := b3.set (off + 4) ((v >>> 32) &&& 0xff).toUInt8
    let b5 := b4.set (off + 5) ((v >>> 40) &&& 0xff).toUInt8
    let b6 := b5.set (off + 6) ((v >>> 48) &&& 0xff).toUInt8
    b6.set (off + 7) ((v >>> 56) &&& 0xff).toUInt8

def rdWidthLE (bs : List UInt8) (off : Nat) (w : Nat) : UInt64 :=
  match w with
  | 1 => (getByte bs off).toUInt64
  | 2 => (rdU16LE bs off).toUInt64
  | 4 => (rdU32LE bs off).toUInt64
  | _ => rdU64LE bs off

-- ===========================================================================
-- Specification primitives (mathematical Int / Nat semantics)
-- ===========================================================================

def toInt16 (x : UInt16) : Int :=
  if x.toNat < 2 ^ 15 then (x.toNat : Int) else (x.toNat : Int) - 2 ^ 16

def toInt32 (x : UInt32) : Int :=
  if x.toNat < 2 ^ 31 then (x.toNat : Int) else (x.toNat : Int) - 2 ^ 32

def toInt64 (x : UInt64) : Int :=
  if x.toNat < 2 ^ 63 then (x.toNat : Int) else (x.toNat : Int) - 2 ^ 64

def ofIntU32 (z : Int) : UInt32 :=
  UInt32.ofNat (Int.emod z (2 ^ 32)).toNat

def ofIntU64 (z : Int) : UInt64 :=
  UInt64.ofNat (Int.emod z (2 ^ 64)).toNat

def sext16Spec (x : UInt16) : UInt64 := ofIntU64 (toInt16 x)
def sext32Spec (x : UInt32) : UInt64 := ofIntU64 (toInt32 x)

def arsh32Spec (x s : UInt32) : UInt32 :=
  ofIntU32 (Int.ediv (toInt32 x) ((2 ^ (s.toNat % 32) : Nat) : Int))

def arsh64Spec (x : UInt64) (s : UInt32) : UInt64 :=
  ofIntU64 (Int.ediv (toInt64 x) ((2 ^ (s.toNat % 64) : Nat) : Int))

def slt64Spec (a b : UInt64) : Bool := decide (toInt64 a < toInt64 b)

def bswap16Spec (x : UInt16) : UInt16 :=
  let b0 := x.toNat % 256
  let b1 := (x.toNat / 256) % 256
  UInt16.ofNat (b0 * 256 + b1)

def bswap32Spec (x : UInt32) : UInt32 :=
  let b0 := x.toNat % 256
  let b1 := (x.toNat / 256) % 256
  let b2 := (x.toNat / 65536) % 256
  let b3 := (x.toNat / 16777216) % 256
  UInt32.ofNat (b0 * 16777216 + b1 * 65536 + b2 * 256 + b3)

def bswap64Spec (x : UInt64) : UInt64 :=
  let lo := bswap32Spec (UInt32.ofNat (x.toNat % 2 ^ 32))
  let hi := bswap32Spec (UInt32.ofNat (x.toNat / 2 ^ 32))
  UInt64.ofNat (lo.toNat * 2 ^ 32 + hi.toNat)

-- Exact solana-sbpf 0.29.0 memory_region.rs:957-964 formula
def memFaultSpec (vmAddr : UInt64) : UInt64 :=
  let raw : Int := toInt64 vmAddr - (MM_STACK_START_NAT : Int)
  let sat : Int := if raw < -(2 ^ 63 : Int) then -(2 ^ 63 : Int) else raw
  let stackFrame : Int := Int.tdiv sat 4096
  if decide (-1 ≤ stackFrame ∧ stackFrame < 65) then ERR_STACK_ACCESS_VIOL else ERR_ACCESS_VIOLATION

def inRegionSpec (vmAddr base : UInt64) (regionLen w : Nat) : Bool :=
  decide (base.toNat ≤ vmAddr.toNat ∧ (vmAddr.toNat - base.toNat) + w ≤ regionLen)

-- ===========================================================================
-- Circuit primitives (exact transcription of leanify/fw/steps/solana/sbpf_step.h)
-- ===========================================================================

def sext16Circuit (x : UInt16) : UInt64 :=
  if (x &&& 0x8000) != 0 then 0xffffffffffff0000 ||| x.toUInt64 else x.toUInt64

def sext32Circuit (x : UInt32) : UInt64 :=
  if (x &&& 0x80000000) != 0 then 0xffffffff00000000 ||| x.toUInt64 else x.toUInt64

def arsh32Circuit (x s : UInt32) : UInt32 :=
  let sh := s &&& 31
  let q := x >>> sh
  if (x &&& 0x80000000) != 0 && sh != 0 then q ||| ~~~(0xffffffff >>> sh) else q

def arsh64Circuit (x : UInt64) (s : UInt32) : UInt64 :=
  let sh := (s &&& 63).toUInt64
  let q := x >>> sh
  if (x &&& 0x8000000000000000) != 0 && sh != 0 then q ||| ~~~(0xffffffffffffffff >>> sh) else q

def slt64Circuit (a b : UInt64) : Bool :=
  decide ((a ^^^ 0x8000000000000000) < (b ^^^ 0x8000000000000000))

def bswap16Circuit (x : UInt16) : UInt16 :=
  (x >>> 8) ||| (x <<< 8)

def bswap32Circuit (x : UInt32) : UInt32 :=
  ((x &&& 0x000000ff) <<< 24) |||
  ((x &&& 0x0000ff00) <<< 8) |||
  ((x &&& 0x00ff0000) >>> 8) |||
  ((x &&& 0xff000000) >>> 24)

def bswap64Circuit (x : UInt64) : UInt64 :=
  let lo := (bswap32Circuit (x &&& 0xffffffff).toUInt32).toUInt64
  let hi := (bswap32Circuit (x >>> 32).toUInt32).toUInt64
  (lo <<< 32) ||| hi

def memFaultCircuit (vmAddr : UInt64) : UInt64 :=
  if MM_STACK_LO ≤ vmAddr && vmAddr ≤ MM_STACK_HI then ERR_STACK_ACCESS_VIOL else ERR_ACCESS_VIOLATION

def inRegionCircuit (vmAddr base : UInt64) (regionLen w : Nat) : Bool :=
  decide (base ≤ vmAddr) && decide (vmAddr - base ≤ UInt64.ofNat (regionLen - w))

-- ===========================================================================
-- Parameterized sBPF V0 step body (instantiated by Spec Ops and Circuit Ops)
-- ===========================================================================

structure SbpfOps where
  sext16   : UInt16 → UInt64
  sext32   : UInt32 → UInt64
  arsh32   : UInt32 → UInt32 → UInt32
  arsh64   : UInt64 → UInt32 → UInt64
  slt64    : UInt64 → UInt64 → Bool
  bswap16  : UInt16 → UInt16
  bswap32  : UInt32 → UInt32
  bswap64  : UInt64 → UInt64
  memFault : UInt64 → UInt64
  inRegion : UInt64 → UInt64 → Nat → Nat → Bool

def specOps : SbpfOps := {
  sext16   := sext16Spec
  sext32   := sext32Spec
  arsh32   := arsh32Spec
  arsh64   := arsh64Spec
  slt64    := slt64Spec
  bswap16  := bswap16Spec
  bswap32  := bswap32Spec
  bswap64  := bswap64Spec
  memFault := memFaultSpec
  inRegion := inRegionSpec
}

def circuitOps : SbpfOps := {
  sext16   := sext16Circuit
  sext32   := sext32Circuit
  arsh32   := arsh32Circuit
  arsh64   := arsh64Circuit
  slt64    := slt64Circuit
  bswap16  := bswap16Circuit
  bswap32  := bswap32Circuit
  bswap64  := bswap64Circuit
  memFault := memFaultCircuit
  inRegion := inRegionCircuit
}

def errResult (st : SbpfState) (code : UInt64) : SbpfResult :=
  { status := ST_ERR, errCode := code, retVal := 0, regs := st.regs, mem := st.mem }

def okResult (regs : List UInt64) (mem : List UInt8) (nextPc : UInt64) : SbpfResult :=
  { status := ST_OK, errCode := ERR_NONE, retVal := 0, regs := setReg regs 11 nextPc, mem := mem }

def memLoad (ops : SbpfOps) (prog mem : List UInt8) (vmAddr : UInt64) (w : Nat) :
    Except UInt64 UInt64 :=
  if ops.inRegion vmAddr MM_BYTECODE_START PROG_LEN w then
    .ok (rdWidthLE prog (vmAddr - MM_BYTECODE_START).toNat w)
  else if ops.inRegion vmAddr MM_INPUT_START MEM_LEN w then
    .ok (rdWidthLE mem (vmAddr - MM_INPUT_START).toNat w)
  else
    .error (ops.memFault vmAddr)

def memStore (ops : SbpfOps) (mem : List UInt8) (vmAddr : UInt64) (w : Nat) (val : UInt64) :
    Except UInt64 (List UInt8) :=
  if ops.inRegion vmAddr MM_INPUT_START MEM_LEN w then
    .ok (wrBytesLE mem (vmAddr - MM_INPUT_START).toNat w val)
  else
    .error (ops.memFault vmAddr)

def stepWith (ops : SbpfOps) (st : SbpfState) : SbpfResult :=
  if st.dueInsnCount ≥ st.instructionMeter then
    errResult st ERR_EXCEEDED_MAX_INSNS
  else
    let pc := getReg st.regs 11
    if pc.toNat ≥ PROG_INSNS then
      errResult st ERR_EXECUTION_OVERRUN
    else
      let base := pc.toNat * 8
      let opc := getByte st.prog base
      let b1 := getByte st.prog (base + 1)
      let dst := (b1 &&& 0x0f).toNat
      let src := ((b1 >>> 4) &&& 0x0f).toNat
      let offU16 := rdU16LE st.prog (base + 2)
      let imm32 := rdU32LE st.prog (base + 4)
      let off64 := ops.sext16 offU16
      let imm64 := ops.sext32 imm32
      if dst > 10 || src > 10 then
        errResult st ERR_VERIFIER
      else if opc == 0x18 && pc.toNat + 1 ≥ PROG_INSNS then
        errResult st ERR_VERIFIER
      else if (opc == 0x34 || opc == 0x94 || opc == 0x37 || opc == 0x97) && imm32 == 0 then
        errResult st ERR_VERIFIER
      else if opc == 0x8d then
        errResult st ERR_VERIFIER
      else
        let nextPc := pc + 1
        let d64 := getReg st.regs dst
        let s64 := getReg st.regs src
        let d32 := d64.toUInt32
        let s32 := s64.toUInt32
        let writeDst (v : UInt64) (npc : UInt64 := nextPc) : SbpfResult :=
          okResult (setReg st.regs dst v) st.mem npc
        let doLoad (w : Nat) : SbpfResult :=
          match memLoad ops st.prog st.mem (s64 + off64) w with
          | .ok v => writeDst v
          | .error e => errResult st e
        let doStore (w : Nat) (v : UInt64) : SbpfResult :=
          match memStore ops st.mem (d64 + off64) w v with
          | .ok m' => okResult st.regs m' nextPc
          | .error e => errResult st e
        let doJmp (cond : Bool) : SbpfResult :=
          okResult st.regs st.mem (if cond then nextPc + off64 else nextPc)
        match opc.toNat with
        -- LDDW
        | 0x18 =>
          let hi := rdU32LE st.prog ((pc.toNat + 1) * 8 + 4)
          writeDst (imm32.toUInt64 ||| (hi.toUInt64 <<< 32)) (pc + 2)
        -- LDX
        | 0x71 => doLoad 1
        | 0x69 => doLoad 2
        | 0x61 => doLoad 4
        | 0x79 => doLoad 8
        -- ST
        | 0x72 => doStore 1 imm64
        | 0x6a => doStore 2 imm64
        | 0x62 => doStore 4 imm64
        | 0x7a => doStore 8 imm64
        -- STX
        | 0x73 => doStore 1 s64
        | 0x6b => doStore 2 s64
        | 0x63 => doStore 4 s64
        | 0x7b => doStore 8 s64
        -- ALU32 (V0 legacy semantics)
        | 0x04 => writeDst (ops.sext32 (d32 + imm32))
        | 0x0c => writeDst (ops.sext32 (d32 + s32))
        | 0x14 => writeDst (ops.sext32 (d32 - imm32))
        | 0x1c => writeDst (ops.sext32 (d32 - s32))
        | 0x24 => writeDst (ops.sext32 (d32 * imm32))
        | 0x2c => writeDst (ops.sext32 (d32 * s32))
        | 0x34 => writeDst (d32 / imm32).toUInt64
        | 0x3c => if s32 == 0 then errResult st ERR_DIVIDE_BY_ZERO else writeDst (d32 / s32).toUInt64
        | 0x44 => writeDst (d32 ||| imm32).toUInt64
        | 0x4c => writeDst (d32 ||| s32).toUInt64
        | 0x54 => writeDst (d32 &&& imm32).toUInt64
        | 0x5c => writeDst (d32 &&& s32).toUInt64
        | 0x64 => writeDst (d32 <<< (imm32 &&& 31)).toUInt64
        | 0x6c => writeDst (d32 <<< (s32 &&& 31)).toUInt64
        | 0x74 => writeDst (d32 >>> (imm32 &&& 31)).toUInt64
        | 0x7c => writeDst (d32 >>> (s32 &&& 31)).toUInt64
        | 0x84 => writeDst (0 - d32).toUInt64
        | 0x94 => writeDst (d32 % imm32).toUInt64
        | 0x9c => if s32 == 0 then errResult st ERR_DIVIDE_BY_ZERO else writeDst (d32 % s32).toUInt64
        | 0xa4 => writeDst (d32 ^^^ imm32).toUInt64
        | 0xac => writeDst (d32 ^^^ s32).toUInt64
        | 0xb4 => writeDst imm32.toUInt64
        | 0xbc => writeDst s32.toUInt64
        | 0xc4 => writeDst (ops.arsh32 d32 imm32).toUInt64
        | 0xcc => writeDst (ops.arsh32 d32 s32).toUInt64
        | 0xd4 => -- LE
          if imm32 == 16 then writeDst (d64 &&& 0xffff)
          else if imm32 == 32 then writeDst (d64 &&& 0xffffffff)
          else if imm32 == 64 then writeDst d64
          else errResult st ERR_INVALID_INSN
        | 0xdc => -- BE
          if imm32 == 16 then writeDst (ops.bswap16 (d64 &&& 0xffff).toUInt16).toUInt64
          else if imm32 == 32 then writeDst (ops.bswap32 (d64 &&& 0xffffffff).toUInt32).toUInt64
          else if imm32 == 64 then writeDst (ops.bswap64 d64)
          else errResult st ERR_INVALID_INSN
        -- ALU64
        | 0x07 => writeDst (d64 + imm64)
        | 0x0f => writeDst (d64 + s64)
        | 0x17 => writeDst (d64 - imm64)
        | 0x1f => writeDst (d64 - s64)
        | 0x27 => writeDst (d64 * imm64)
        | 0x2f => writeDst (d64 * s64)
        | 0x37 => writeDst (d64 / imm64)
        | 0x3f => if s64 == 0 then errResult st ERR_DIVIDE_BY_ZERO else writeDst (d64 / s64)
        | 0x47 => writeDst (d64 ||| imm64)
        | 0x4f => writeDst (d64 ||| s64)
        | 0x57 => writeDst (d64 &&& imm64)
        | 0x5f => writeDst (d64 &&& s64)
        | 0x67 => writeDst (d64 <<< (imm32 &&& 63).toUInt64)
        | 0x6f => writeDst (d64 <<< (s64.toUInt32 &&& 63).toUInt64)
        | 0x77 => writeDst (d64 >>> (imm32 &&& 63).toUInt64)
        | 0x7f => writeDst (d64 >>> (s64.toUInt32 &&& 63).toUInt64)
        | 0x87 => writeDst (0 - d64)
        | 0x97 => writeDst (d64 % imm64)
        | 0x9f => if s64 == 0 then errResult st ERR_DIVIDE_BY_ZERO else writeDst (d64 % s64)
        | 0xa7 => writeDst (d64 ^^^ imm64)
        | 0xaf => writeDst (d64 ^^^ s64)
        | 0xb7 => writeDst imm64
        | 0xbf => writeDst s64
        | 0xc7 => writeDst (ops.arsh64 d64 imm32)
        | 0xcf => writeDst (ops.arsh64 d64 s64.toUInt32)
        -- JMP64
        | 0x05 => doJmp true
        | 0x15 => doJmp (d64 == imm64)
        | 0x1d => doJmp (d64 == s64)
        | 0x25 => doJmp (decide (d64 > imm64))
        | 0x2d => doJmp (decide (d64 > s64))
        | 0x35 => doJmp (decide (d64 ≥ imm64))
        | 0x3d => doJmp (decide (d64 ≥ s64))
        | 0x45 => doJmp ((d64 &&& imm64) != 0)
        | 0x4d => doJmp ((d64 &&& s64) != 0)
        | 0x55 => doJmp (d64 != imm64)
        | 0x5d => doJmp (d64 != s64)
        | 0x65 => doJmp (ops.slt64 imm64 d64)
        | 0x6d => doJmp (ops.slt64 s64 d64)
        | 0x75 => doJmp (!(ops.slt64 d64 imm64))
        | 0x7d => doJmp (!(ops.slt64 d64 s64))
        | 0xa5 => doJmp (decide (d64 < imm64))
        | 0xad => doJmp (decide (d64 < s64))
        | 0xb5 => doJmp (decide (d64 ≤ imm64))
        | 0xbd => doJmp (decide (d64 ≤ s64))
        | 0xc5 => doJmp (ops.slt64 d64 imm64)
        | 0xcd => doJmp (ops.slt64 d64 s64)
        | 0xd5 => doJmp (!(ops.slt64 imm64 d64))
        | 0xdd => doJmp (!(ops.slt64 s64 d64))
        -- EXIT
        | 0x95 =>
          { status := ST_HALT, errCode := ERR_NONE, retVal := getReg st.regs 0,
            regs := st.regs, mem := st.mem }
        | _ => errResult st ERR_UNSUPPORTED_INSN

def spec_step (st : SbpfState) : SbpfResult := stepWith specOps st
def circuit_step (st : SbpfState) : SbpfResult := stepWith circuitOps st

-- ===========================================================================
-- Equivalence Proofs (core Lean 4, no sorry/native_decide/bv_decide)
-- ===========================================================================

private theorem u16_lt (x : UInt16) : x.toNat < 2 ^ 16 := x.toBitVec.isLt
private theorem u32_lt (x : UInt32) : x.toNat < 2 ^ 32 := x.toBitVec.isLt
private theorem u64_lt (x : UInt64) : x.toNat < 2 ^ 64 := x.toBitVec.isLt

private theorem u16_ext {a b : UInt16} (h : a.toNat = b.toNat) : a = b :=
  UInt16.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)
private theorem u32_ext {a b : UInt32} (h : a.toNat = b.toNat) : a = b :=
  UInt32.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)
private theorem u64_ext {a b : UInt64} (h : a.toNat = b.toNat) : a = b :=
  UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq h)

private theorem nat_and_two_pow_eq (x k : Nat) (hx : x < 2 ^ (k + 1)) :
    (x &&& 2 ^ k = 0) ↔ x < 2 ^ k := by
  constructor
  · intro h
    have htb : x.testBit k = false := by
      have := congrArg (fun n => n.testBit k) h
      simp [Nat.testBit_and] at this
      exact this
    have hpow : 2 ^ (k + 1) = 2 ^ k * 2 := Nat.pow_succ 2 k
    have hdiv : x / 2 ^ k < 2 := by
      rw [hpow] at hx
      exact Nat.div_lt_of_lt_mul hx
    have hmod : (x / 2 ^ k) % 2 = 0 := by
      rw [Nat.testBit, Nat.shiftRight_eq_div_pow, Nat.and_comm, Nat.and_one_is_mod] at htb
      have hne : ((x / 2 ^ k) % 2 != 0) = false := htb
      have hbeq : ((x / 2 ^ k) % 2 == 0) = true := by
        cases hq : ((x / 2 ^ k) % 2 == 0) <;> simp [bne, hq] at hne ⊢
      exact beq_iff_eq.mp hbeq
    have hd0 : x / 2 ^ k = 0 := by
      have : ∀ q : Nat, q < 2 → q % 2 = 0 → q = 0 := by intro q; omega
      exact this (x / 2 ^ k) hdiv hmod
    have hdm := Nat.div_add_mod x (2 ^ k)
    have hm := Nat.mod_lt x (Nat.two_pow_pos k)
    rw [hd0, Nat.mul_zero, Nat.zero_add] at hdm
    omega
  · intro hlt
    apply Nat.eq_of_testBit_eq
    intro j
    rw [Nat.testBit_and, Nat.testBit_two_pow, Nat.zero_testBit]
    by_cases hjk : k = j
    · subst hjk
      simp [Nat.testBit_lt_two_pow hlt]
    · simp [hjk]

private theorem int_add_emod_self (a b : Int) : Int.emod (a + b) b = Int.emod a b := by
  change (a + b) % b = a % b
  rw [Int.add_emod, Int.emod_self, Int.add_zero, Int.emod_emod]

private theorem nat_or_disjoint_high (hi lo k : Nat) (hlo : lo < 2 ^ k) :
    (hi * 2 ^ k) ||| lo = hi * 2 ^ k + lo := by
  apply Nat.eq_of_testBit_eq
  intro j
  rw [Nat.testBit_or]
  have hsum : (hi * 2 ^ k + lo).testBit j = if j < k then lo.testBit j else hi.testBit (j - k) := by
    rw [Nat.mul_comm]
    exact Nat.testBit_two_pow_mul_add hi hlo j
  rw [hsum]
  by_cases hj : j < k
  · simp only [hj, ↓reduceIte]
    have hmul : (hi * 2 ^ k).testBit j = false := by
      have h0 : (2 ^ k * hi + 0).testBit j = false := by
        rw [Nat.testBit_two_pow_mul_add hi (Nat.two_pow_pos k) j]; simp [hj]
      simpa [Nat.mul_comm] using h0
    simp [hmul]
  · simp only [hj, ↓reduceIte]
    have hlo0 : lo.testBit j = false :=
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hlo (Nat.pow_le_pow_right (by omega) (Nat.le_of_not_lt hj)))
    have hmul : (hi * 2 ^ k).testBit j = hi.testBit (j - k) := by
      have h0 : (2 ^ k * hi + 0).testBit j = hi.testBit (j - k) := by
        rw [Nat.testBit_two_pow_mul_add hi (Nat.two_pow_pos k) j]; simp [hj]
      simpa [Nat.mul_comm] using h0
    simp [hmul, hlo0]

private theorem sext16_eq (x : UInt16) : sext16Circuit x = sext16Spec x := by
  apply u64_ext
  unfold sext16Circuit sext16Spec ofIntU64 toInt16
  have hx := u16_lt x
  have hbit : ((x &&& (0x8000 : UInt16)) == 0) ↔ x.toNat < 2 ^ 15 := by
    rw [beq_iff_eq]
    have h0 : (x &&& (0x8000 : UInt16) = 0) ↔ (x &&& (0x8000 : UInt16)).toNat = 0 :=
      ⟨fun h => by rw [h]; rfl, fun h => u16_ext h⟩
    rw [h0, UInt16.toNat_and]
    have h8 : (0x8000 : UInt16).toNat = 2 ^ 15 := by decide
    rw [h8]
    exact nat_and_two_pow_eq x.toNat 15 hx
  by_cases h : x.toNat < 2 ^ 15
  · have hb : ((x &&& (0x8000 : UInt16)) != 0) = false := by
      simp [bne, hbit.mpr h]
    simp only [hb, Bool.false_eq_true, ↓reduceIte, h]
    rw [UInt16.toNat_toUInt64, UInt64.toNat_ofNat']
    have he : Int.emod (x.toNat : Int) (2 ^ 64) = (x.toNat : Int) := by
      exact Int.emod_eq_of_lt (by omega) (by omega)
    rw [he, Int.toNat_natCast]
    exact (Nat.mod_eq_of_lt (by omega)).symm
  · have hb : ((x &&& (0x8000 : UInt16)) != 0) = true := by
      have hf : ((x &&& (0x8000 : UInt16)) == 0) = false := by
        cases hq : ((x &&& (0x8000 : UInt16)) == 0)
        · rfl
        · exact absurd (hbit.mp hq) h
      simp [bne, hf]
    simp only [hb, ↓reduceIte, h]
    rw [UInt64.toNat_or, UInt16.toNat_toUInt64, UInt64.toNat_ofNat']
    have hmask : (0xffffffffffff0000 : UInt64).toNat = (2 ^ 48 - 1) * 2 ^ 16 := by decide
    rw [hmask, nat_or_disjoint_high (2 ^ 48 - 1) x.toNat 16 hx]
    have he : Int.emod ((x.toNat : Int) - 2 ^ 16) (2 ^ 64) =
        (((2 ^ 48 - 1) * 2 ^ 16 + x.toNat : Nat) : Int) := by
      have h1 : (x.toNat : Int) - 2 ^ 16 + 2 ^ 64 = (((2 ^ 48 - 1) * 2 ^ 16 + x.toNat : Nat) : Int) := by
        omega
      have h2 : Int.emod ((x.toNat : Int) - 2 ^ 16) (2 ^ 64) =
          Int.emod ((x.toNat : Int) - 2 ^ 16 + 2 ^ 64) (2 ^ 64) := by
        rw [int_add_emod_self]
      rw [h2, h1]
      exact Int.emod_eq_of_lt (by omega) (by omega)
    rw [he, Int.toNat_natCast]
    exact (Nat.mod_eq_of_lt (by omega)).symm

private theorem sext32_eq (x : UInt32) : sext32Circuit x = sext32Spec x := by
  apply u64_ext
  unfold sext32Circuit sext32Spec ofIntU64 toInt32
  have hx := u32_lt x
  have hbit : ((x &&& (0x80000000 : UInt32)) == 0) ↔ x.toNat < 2 ^ 31 := by
    rw [beq_iff_eq]
    have h0 : (x &&& (0x80000000 : UInt32) = 0) ↔ (x &&& (0x80000000 : UInt32)).toNat = 0 :=
      ⟨fun h => by rw [h]; rfl, fun h => u32_ext h⟩
    rw [h0, UInt32.toNat_and]
    have h8 : (0x80000000 : UInt32).toNat = 2 ^ 31 := by decide
    rw [h8]
    exact nat_and_two_pow_eq x.toNat 31 hx
  by_cases h : x.toNat < 2 ^ 31
  · have hb : ((x &&& (0x80000000 : UInt32)) != 0) = false := by
      simp [bne, hbit.mpr h]
    simp only [hb, Bool.false_eq_true, ↓reduceIte, h]
    rw [UInt32.toNat_toUInt64, UInt64.toNat_ofNat']
    have he : Int.emod (x.toNat : Int) (2 ^ 64) = (x.toNat : Int) :=
      Int.emod_eq_of_lt (by omega) (by omega)
    rw [he, Int.toNat_natCast]
    exact (Nat.mod_eq_of_lt (by omega)).symm
  · have hb : ((x &&& (0x80000000 : UInt32)) != 0) = true := by
      have hf : ((x &&& (0x80000000 : UInt32)) == 0) = false := by
        cases hq : ((x &&& (0x80000000 : UInt32)) == 0)
        · rfl
        · exact absurd (hbit.mp hq) h
      simp [bne, hf]
    simp only [hb, ↓reduceIte, h]
    rw [UInt64.toNat_or, UInt32.toNat_toUInt64, UInt64.toNat_ofNat']
    have hmask : (0xffffffff00000000 : UInt64).toNat = (2 ^ 32 - 1) * 2 ^ 32 := by decide
    rw [hmask, nat_or_disjoint_high (2 ^ 32 - 1) x.toNat 32 hx]
    have he : Int.emod ((x.toNat : Int) - 2 ^ 32) (2 ^ 64) =
        (((2 ^ 32 - 1) * 2 ^ 32 + x.toNat : Nat) : Int) := by
      have h1 : (x.toNat : Int) - 2 ^ 32 + 2 ^ 64 = (((2 ^ 32 - 1) * 2 ^ 32 + x.toNat : Nat) : Int) := by
        omega
      have h2 : Int.emod ((x.toNat : Int) - 2 ^ 32) (2 ^ 64) =
          Int.emod ((x.toNat : Int) - 2 ^ 32 + 2 ^ 64) (2 ^ 64) := by
        rw [int_add_emod_self]
      rw [h2, h1]
      exact Int.emod_eq_of_lt (by omega) (by omega)
    rw [he, Int.toNat_natCast]
    exact (Nat.mod_eq_of_lt (by omega)).symm

private theorem xor_msb64 (x : UInt64) :
    (x ^^^ (0x8000000000000000 : UInt64)).toNat =
      if x.toNat < 2 ^ 63 then x.toNat + 2 ^ 63 else x.toNat - 2 ^ 63 := by
  have hx := u64_lt x
  rw [UInt64.toNat_xor]
  have h8 : (0x8000000000000000 : UInt64).toNat = 2 ^ 63 := by decide
  rw [h8]
  apply Nat.eq_of_testBit_eq
  intro j
  rw [Nat.testBit_xor, Nat.testBit_two_pow]
  by_cases hlt : x.toNat < 2 ^ 63
  · simp only [hlt, ↓reduceIte]
    have hadd : (x.toNat + 2 ^ 63).testBit j =
        if j < 63 then x.toNat.testBit j else (1 : Nat).testBit (j - 63) := by
      have := Nat.testBit_two_pow_mul_add 1 hlt j
      simpa [Nat.mul_one, Nat.add_comm] using this
    rw [hadd]
    by_cases hj : j < 63
    · have hne : decide (63 = j) = false := decide_eq_false (by omega)
      simp [hj, hne]
    · by_cases heq : j = 63
      · subst heq
        have hx0 : x.toNat.testBit 63 = false := Nat.testBit_lt_two_pow hlt
        simp [hx0]
      · have hx0 : x.toNat.testBit j = false :=
          Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hlt (Nat.pow_le_pow_right (by omega) (by omega)))
        have h10 : (1 : Nat).testBit (j - 63) = false := by
          apply Nat.testBit_lt_two_pow
          have : 1 ≤ j - 63 := by omega
          calc 1 < 2 ^ 1 := by decide
            _ ≤ 2 ^ (j - 63) := Nat.pow_le_pow_right (by omega) this
        have hne : decide (63 = j) = false := decide_eq_false (by omega)
        simp [hj, hne, hx0, h10]
  · simp only [hlt, ↓reduceIte]
    have hsub_lt : x.toNat - 2 ^ 63 < 2 ^ 63 := by omega
    have hx_eq : x.toNat = 2 ^ 63 * 1 + (x.toNat - 2 ^ 63) := by omega
    have htb : x.toNat.testBit j =
        if j < 63 then (x.toNat - 2 ^ 63).testBit j else (1 : Nat).testBit (j - 63) := by
      conv => lhs; rw [hx_eq]
      exact Nat.testBit_two_pow_mul_add 1 hsub_lt j
    rw [htb]
    by_cases hj : j < 63
    · have hne : decide (63 = j) = false := decide_eq_false (by omega)
      simp [hj, hne]
    · by_cases heq : j = 63
      · subst heq
        have hs0 : (x.toNat - 2 ^ 63).testBit 63 = false := Nat.testBit_lt_two_pow hsub_lt
        simp [hs0]
      · have hs0 : (x.toNat - 2 ^ 63).testBit j = false :=
          Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hsub_lt (Nat.pow_le_pow_right (by omega) (by omega)))
        have h10 : (1 : Nat).testBit (j - 63) = false := by
          apply Nat.testBit_lt_two_pow
          have : 1 ≤ j - 63 := by omega
          calc 1 < 2 ^ 1 := by decide
            _ ≤ 2 ^ (j - 63) := Nat.pow_le_pow_right (by omega) this
        have hne : decide (63 = j) = false := decide_eq_false (by omega)
        simp [hj, hne, hs0, h10]

private theorem slt64_eq (a b : UInt64) : slt64Circuit a b = slt64Spec a b := by
  unfold slt64Circuit slt64Spec toInt64
  apply Bool.eq_iff_iff.mpr
  simp only [decide_eq_true_eq]
  have ha := u64_lt a
  have hb := u64_lt b
  have hlt_iff : ((a ^^^ 0x8000000000000000) < (b ^^^ 0x8000000000000000)) ↔
      (a ^^^ 0x8000000000000000).toNat < (b ^^^ 0x8000000000000000).toNat := Iff.rfl
  rw [hlt_iff, xor_msb64 a, xor_msb64 b]
  split <;> split <;> omega

-- Generic arithmetic right shift proof for width W ∈ {32, 64}
private theorem nat_arsh_neg (x W sh : Nat) (hsh0 : 0 < sh) (hsh : sh < W)
    (hhi : x < 2 ^ W) :
    let q := x / 2 ^ sh
    let mask := (2 ^ W - 1) - (2 ^ W - 1) / 2 ^ sh
    (q ||| mask) = (Int.emod (Int.ediv ((x : Int) - 2 ^ W) (2 ^ sh)) (2 ^ W)).toNat := by
  intro q mask
  have hpow : 2 ^ W = 2 ^ sh * 2 ^ (W - sh) := by
    rw [← Nat.pow_add, Nat.add_sub_of_le (by omega)]
  have hpos_sh : 0 < 2 ^ sh := Nat.two_pow_pos sh
  have hpos_rem : 0 < 2 ^ (W - sh) := Nat.two_pow_pos (W - sh)
  have hq_lt : q < 2 ^ (W - sh) := by
    dsimp only [q]
    rw [hpow] at hhi
    exact Nat.div_lt_of_lt_mul hhi
  have hdiv_all1 : (2 ^ W - 1) / 2 ^ sh = 2 ^ (W - sh) - 1 := by
    have h1 : 2 ^ W - 1 = (2 ^ sh - 1) + (2 ^ (W - sh) - 1) * 2 ^ sh := by
      have hmul : (2 ^ (W - sh) - 1) * 2 ^ sh + 2 ^ sh = 2 ^ W := by
        rw [Nat.sub_mul, Nat.one_mul, Nat.mul_comm, ← hpow]
        have : 2 ^ sh ≤ 2 ^ W := Nat.pow_le_pow_right (by omega) (by omega)
        omega
      omega
    rw [h1, Nat.add_mul_div_right _ _ hpos_sh,
        Nat.div_eq_of_lt (by omega : 2 ^ sh - 1 < 2 ^ sh), Nat.zero_add]
  have hmask_eq : mask = (2 ^ sh - 1) * 2 ^ (W - sh) := by
    dsimp only [mask]
    rw [hdiv_all1]
    have hmul : (2 ^ sh - 1) * 2 ^ (W - sh) + 2 ^ (W - sh) = 2 ^ W := by
      rw [Nat.sub_mul, Nat.one_mul, ← hpow]
      have : 2 ^ (W - sh) ≤ 2 ^ W := Nat.pow_le_pow_right (by omega) (by omega)
      omega
    omega
  rw [hmask_eq, Nat.or_comm, nat_or_disjoint_high (2 ^ sh - 1) q (W - sh) hq_lt]
  have hpow_int : ((2 ^ W : Nat) : Int) = ((2 ^ sh : Nat) : Int) * ((2 ^ (W - sh) : Nat) : Int) := by
    exact_mod_cast hpow
  have hdiv_int : Int.ediv ((x : Int) - ((2 ^ W : Nat) : Int)) ((2 ^ sh : Nat) : Int) =
      (q : Int) - ((2 ^ (W - sh) : Nat) : Int) := by
    have hpos_i : (0 : Int) < ((2 ^ sh : Nat) : Int) := by exact_mod_cast hpos_sh
    have hq_eq : (x : Int) = ((2 ^ sh : Nat) : Int) * (q : Int) + ((x % 2 ^ sh : Nat) : Int) := by
      have hd : 2 ^ sh * q + x % 2 ^ sh = x := Nat.div_add_mod x (2 ^ sh)
      exact_mod_cast hd.symm
    have hrem_lt : ((x % 2 ^ sh : Nat) : Int) < ((2 ^ sh : Nat) : Int) := by
      exact_mod_cast Nat.mod_lt x hpos_sh
    have hrew : (x : Int) - ((2 ^ W : Nat) : Int) =
        ((2 ^ sh : Nat) : Int) * ((q : Int) - ((2 ^ (W - sh) : Nat) : Int)) + ((x % 2 ^ sh : Nat) : Int) := by
      rw [hq_eq, hpow_int, Int.mul_sub]; omega
    rw [hrew]
    change (((2 ^ sh : Nat) : Int) * ((q : Int) - ((2 ^ (W - sh) : Nat) : Int)) + ((x % 2 ^ sh : Nat) : Int)) /
      ((2 ^ sh : Nat) : Int) = _
    rw [Int.mul_add_ediv_left _ _ (by omega)]
    have h0 : ((x % 2 ^ sh : Nat) : Int) / ((2 ^ sh : Nat) : Int) = 0 :=
      Int.ediv_eq_zero_of_lt (by omega) hrem_lt
    omega
  have hpow_cast : (2 ^ W : Int) = ((2 ^ W : Nat) : Int) := by exact_mod_cast rfl
  have hsh_cast : (2 ^ sh : Int) = ((2 ^ sh : Nat) : Int) := by exact_mod_cast rfl
  rw [hpow_cast, hsh_cast, hdiv_int]
  have hmul : (2 ^ sh - 1) * 2 ^ (W - sh) + 2 ^ (W - sh) = 2 ^ W := by
    rw [Nat.sub_mul, Nat.one_mul, ← hpow]
    have : 2 ^ (W - sh) ≤ 2 ^ W := Nat.pow_le_pow_right (by omega) (by omega)
    omega
  have hval : (q : Int) - ((2 ^ (W - sh) : Nat) : Int) + ((2 ^ W : Nat) : Int) =
      (((2 ^ sh - 1) * 2 ^ (W - sh) + q : Nat) : Int) := by
    have hmul_i : (((2 ^ sh - 1) * 2 ^ (W - sh) : Nat) : Int) + ((2 ^ (W - sh) : Nat) : Int) =
        ((2 ^ W : Nat) : Int) := by exact_mod_cast hmul
    rw [← hmul_i, Int.natCast_add]
    omega
  have hlt_nat : (2 ^ sh - 1) * 2 ^ (W - sh) + q < 2 ^ W := by omega
  have he : Int.emod ((q : Int) - ((2 ^ (W - sh) : Nat) : Int)) ((2 ^ W : Nat) : Int) =
      (((2 ^ sh - 1) * 2 ^ (W - sh) + q : Nat) : Int) := by
    rw [← int_add_emod_self, hval]
    exact Int.emod_eq_of_lt (Int.natCast_nonneg _) (by exact_mod_cast hlt_nat)
  rw [he, Int.toNat_natCast]

private theorem arsh32_eq (x s : UInt32) : arsh32Circuit x s = arsh32Spec x s := by
  apply u32_ext
  unfold arsh32Circuit arsh32Spec ofIntU32 toInt32
  dsimp only
  have hx := u32_lt x
  have hsh : (s &&& 31).toNat = s.toNat % 32 := by
    have h31 : (31 : UInt32) = UInt32.ofNat (2 ^ 5 - 1) := by decide
    rw [h31, UInt32.toNat_and, UInt32.toNat_ofNat']
    rw [Nat.mod_eq_of_lt (by decide : 2 ^ 5 - 1 < 2 ^ 32), Nat.and_two_pow_sub_one_eq_mod]
  have hq : (x >>> (s &&& 31)).toNat = x.toNat / 2 ^ (s.toNat % 32) := by
    rw [UInt32.toNat_shiftRight, hsh, Nat.mod_eq_of_lt (by omega : s.toNat % 32 < 32),
        Nat.shiftRight_eq_div_pow]
  have hneg_iff : ((x &&& (0x80000000 : UInt32)) == 0) ↔ x.toNat < 2 ^ 31 := by
    rw [beq_iff_eq]
    have h0 : (x &&& (0x80000000 : UInt32) = 0) ↔ (x &&& (0x80000000 : UInt32)).toNat = 0 :=
      ⟨fun h => by rw [h]; rfl, fun h => u32_ext h⟩
    rw [h0, UInt32.toNat_and]
    have h8 : (0x80000000 : UInt32).toNat = 2 ^ 31 := by decide
    rw [h8]
    exact nat_and_two_pow_eq x.toNat 31 hx
  by_cases hpos : x.toNat < 2 ^ 31
  · have hb : ((x &&& 0x80000000) != 0) = false := by simp [bne, hneg_iff.mpr hpos]
    simp only [hb, Bool.false_and, Bool.false_eq_true, ↓reduceIte, hpos]
    rw [hq, UInt32.toNat_ofNat']
    have he1 : Int.ediv (x.toNat : Int) ((2 ^ (s.toNat % 32) : Nat) : Int) =
        ((x.toNat / 2 ^ (s.toNat % 32) : Nat) : Int) :=
      (Int.natCast_ediv x.toNat (2 ^ (s.toNat % 32))).symm
    rw [he1]
    have hqlt : x.toNat / 2 ^ (s.toNat % 32) < 2 ^ 32 :=
      Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hx
    have he2 : Int.emod ((x.toNat / 2 ^ (s.toNat % 32) : Nat) : Int) (2 ^ 32) =
        ((x.toNat / 2 ^ (s.toNat % 32) : Nat) : Int) :=
      Int.emod_eq_of_lt (by omega) (by exact_mod_cast hqlt)
    rw [he2, Int.toNat_natCast, Nat.mod_eq_of_lt hqlt]
  · have hb : ((x &&& 0x80000000) != 0) = true := by
      have hf : ((x &&& 0x80000000) == 0) = false := by
        cases hq0 : ((x &&& 0x80000000) == 0)
        · rfl
        · exact absurd (hneg_iff.mp hq0) hpos
      simp [bne, hf]
    by_cases hsh0 : (s &&& 31) = 0
    · have hs0 : s.toNat % 32 = 0 := by rw [← hsh, hsh0]; rfl
      simp only [hb, hsh0, bne_self_eq_false, Bool.and_false, Bool.false_eq_true, ↓reduceIte, hpos]
      rw [UInt32.toNat_shiftRight]
      simp only [hs0, Nat.pow_zero, Int.natCast_one, UInt32.toNat_ofNat']
      have hdiv1 : Int.ediv ((x.toNat : Int) - 2 ^ 32) 1 = (x.toNat : Int) - 2 ^ 32 := Int.ediv_one _
      rw [hdiv1]
      have h0n : (0 : UInt32).toNat % 32 = 0 := by decide
      rw [h0n, Nat.shiftRight_zero]
      have he : Int.emod ((x.toNat : Int) - 2 ^ 32) (2 ^ 32) = (x.toNat : Int) := by
        rw [← int_add_emod_self]
        have : (x.toNat : Int) - 2 ^ 32 + 2 ^ 32 = (x.toNat : Int) := by omega
        rw [this]
        exact Int.emod_eq_of_lt (by omega) (by exact_mod_cast hx)
      rw [he, Int.toNat_natCast, Nat.mod_eq_of_lt hx]
    · have hsh_ne : ((s &&& 31) != 0) = true := bne_iff_ne.mpr hsh0
      have hsh_pos : 0 < s.toNat % 32 := by
        cases Nat.eq_zero_or_pos (s.toNat % 32) with
        | inl hz => exact absurd (u32_ext (by rw [hsh, hz]; rfl)) hsh0
        | inr hp => exact hp
      simp only [hb, hsh_ne, Bool.and_self, ↓reduceIte, hpos]
      rw [UInt32.toNat_or, hq, UInt32.toNat_ofNat']
      have hcomp : (~~~((0xffffffff : UInt32) >>> (s &&& 31))).toNat =
          (2 ^ 32 - 1) - (2 ^ 32 - 1) / 2 ^ (s.toNat % 32) := by
        rw [UInt32.toNat_not, UInt32.toNat_shiftRight, hsh,
            Nat.mod_eq_of_lt (by omega : s.toNat % 32 < 32), Nat.shiftRight_eq_div_pow]
        have hf : (0xffffffff : UInt32).toNat = 2 ^ 32 - 1 := by decide
        have hsz : UInt32.size = 2 ^ 32 := rfl
        rw [hf, hsz]
      rw [hcomp]
      have hmain := nat_arsh_neg x.toNat 32 (s.toNat % 32) hsh_pos (by omega) hx
      dsimp only at hmain
      have hcast : ((2 ^ (s.toNat % 32) : Nat) : Int) = (2 ^ (s.toNat % 32) : Int) := by
        exact_mod_cast rfl
      rw [hmain, hcast]
      have hlt_i : Int.emod (Int.ediv ((x.toNat : Int) - 2 ^ 32) (2 ^ (s.toNat % 32))) (2 ^ 32) < (2 ^ 32 : Int) :=
        Int.emod_lt_of_pos _ (by omega)
      have hnn_i : 0 ≤ Int.emod (Int.ediv ((x.toNat : Int) - 2 ^ 32) (2 ^ (s.toNat % 32))) (2 ^ 32) :=
        Int.emod_nonneg _ (by omega)
      have hlt : (Int.emod (Int.ediv ((x.toNat : Int) - 2 ^ 32) (2 ^ (s.toNat % 32))) (2 ^ 32)).toNat < 2 ^ 32 := by
        omega
      rw [Nat.mod_eq_of_lt hlt]

private theorem arsh64_eq (x : UInt64) (s : UInt32) : arsh64Circuit x s = arsh64Spec x s := by
  apply u64_ext
  unfold arsh64Circuit arsh64Spec ofIntU64 toInt64
  dsimp only
  have hx := u64_lt x
  have hsh : (s &&& 63).toUInt64.toNat = s.toNat % 64 := by
    rw [UInt32.toNat_toUInt64]
    have h63 : (63 : UInt32) = UInt32.ofNat (2 ^ 6 - 1) := by decide
    rw [h63, UInt32.toNat_and, UInt32.toNat_ofNat']
    rw [Nat.mod_eq_of_lt (by decide : 2 ^ 6 - 1 < 2 ^ 32), Nat.and_two_pow_sub_one_eq_mod]
  have hq : (x >>> (s &&& 63).toUInt64).toNat = x.toNat / 2 ^ (s.toNat % 64) := by
    rw [UInt64.toNat_shiftRight, hsh, Nat.mod_eq_of_lt (by omega : s.toNat % 64 < 64),
        Nat.shiftRight_eq_div_pow]
  have hneg_iff : ((x &&& (0x8000000000000000 : UInt64)) == 0) ↔ x.toNat < 2 ^ 63 := by
    rw [beq_iff_eq]
    have h0 : (x &&& (0x8000000000000000 : UInt64) = 0) ↔
        (x &&& (0x8000000000000000 : UInt64)).toNat = 0 :=
      ⟨fun h => by rw [h]; rfl, fun h => u64_ext h⟩
    rw [h0, UInt64.toNat_and]
    have h8 : (0x8000000000000000 : UInt64).toNat = 2 ^ 63 := by decide
    rw [h8]
    exact nat_and_two_pow_eq x.toNat 63 hx
  by_cases hpos : x.toNat < 2 ^ 63
  · have hb : ((x &&& 0x8000000000000000) != 0) = false := by simp [bne, hneg_iff.mpr hpos]
    simp only [hb, Bool.false_and, Bool.false_eq_true, ↓reduceIte, hpos]
    rw [hq, UInt64.toNat_ofNat']
    have he1 : Int.ediv (x.toNat : Int) ((2 ^ (s.toNat % 64) : Nat) : Int) =
        ((x.toNat / 2 ^ (s.toNat % 64) : Nat) : Int) :=
      (Int.natCast_ediv x.toNat (2 ^ (s.toNat % 64))).symm
    rw [he1]
    have hqlt : x.toNat / 2 ^ (s.toNat % 64) < 2 ^ 64 :=
      Nat.lt_of_le_of_lt (Nat.div_le_self _ _) hx
    have he2 : Int.emod ((x.toNat / 2 ^ (s.toNat % 64) : Nat) : Int) (2 ^ 64) =
        ((x.toNat / 2 ^ (s.toNat % 64) : Nat) : Int) :=
      Int.emod_eq_of_lt (by omega) (by exact_mod_cast hqlt)
    rw [he2, Int.toNat_natCast, Nat.mod_eq_of_lt hqlt]
  · have hb : ((x &&& 0x8000000000000000) != 0) = true := by
      have hf : ((x &&& 0x8000000000000000) == 0) = false := by
        cases hq0 : ((x &&& 0x8000000000000000) == 0)
        · rfl
        · exact absurd (hneg_iff.mp hq0) hpos
      simp [bne, hf]
    by_cases hsh0 : (s &&& 63).toUInt64 = 0
    · have hs0 : s.toNat % 64 = 0 := by rw [← hsh, hsh0]; rfl
      simp only [hb, hsh0, bne_self_eq_false, Bool.and_false, Bool.false_eq_true, ↓reduceIte, hpos]
      rw [UInt64.toNat_shiftRight]
      simp only [hs0, Nat.pow_zero, Int.natCast_one, UInt64.toNat_ofNat']
      have hdiv1 : Int.ediv ((x.toNat : Int) - 2 ^ 64) 1 = (x.toNat : Int) - 2 ^ 64 := Int.ediv_one _
      rw [hdiv1]
      have h0n : (0 : UInt64).toNat % 64 = 0 := by decide
      rw [h0n, Nat.shiftRight_zero]
      have he : Int.emod ((x.toNat : Int) - 2 ^ 64) (2 ^ 64) = (x.toNat : Int) := by
        rw [← int_add_emod_self]
        have : (x.toNat : Int) - 2 ^ 64 + 2 ^ 64 = (x.toNat : Int) := by omega
        rw [this]
        exact Int.emod_eq_of_lt (by omega) (by exact_mod_cast hx)
      rw [he, Int.toNat_natCast, Nat.mod_eq_of_lt hx]
    · have hsh_ne : ((s &&& 63).toUInt64 != 0) = true := bne_iff_ne.mpr hsh0
      have hsh_pos : 0 < s.toNat % 64 := by
        cases Nat.eq_zero_or_pos (s.toNat % 64) with
        | inl hz => exact absurd (u64_ext (by rw [hsh, hz]; rfl)) hsh0
        | inr hp => exact hp
      simp only [hb, hsh_ne, Bool.and_self, ↓reduceIte, hpos]
      rw [UInt64.toNat_or, hq, UInt64.toNat_ofNat']
      have hcomp : (~~~((0xffffffffffffffff : UInt64) >>> (s &&& 63).toUInt64)).toNat =
          (2 ^ 64 - 1) - (2 ^ 64 - 1) / 2 ^ (s.toNat % 64) := by
        rw [UInt64.toNat_not, UInt64.toNat_shiftRight, hsh,
            Nat.mod_eq_of_lt (by omega : s.toNat % 64 < 64), Nat.shiftRight_eq_div_pow]
        have hf : (0xffffffffffffffff : UInt64).toNat = 2 ^ 64 - 1 := by decide
        have hsz : UInt64.size = 2 ^ 64 := rfl
        rw [hf, hsz]
      rw [hcomp]
      have hmain := nat_arsh_neg x.toNat 64 (s.toNat % 64) hsh_pos (by omega) hx
      dsimp only at hmain
      have hcast : ((2 ^ (s.toNat % 64) : Nat) : Int) = (2 ^ (s.toNat % 64) : Int) := by
        exact_mod_cast rfl
      rw [hmain, hcast]
      have hlt_i : Int.emod (Int.ediv ((x.toNat : Int) - 2 ^ 64) (2 ^ (s.toNat % 64))) (2 ^ 64) < (2 ^ 64 : Int) :=
        Int.emod_lt_of_pos _ (by omega)
      have hnn_i : 0 ≤ Int.emod (Int.ediv ((x.toNat : Int) - 2 ^ 64) (2 ^ (s.toNat % 64))) (2 ^ 64) :=
        Int.emod_nonneg _ (by omega)
      have hlt : (Int.emod (Int.ediv ((x.toNat : Int) - 2 ^ 64) (2 ^ (s.toNat % 64))) (2 ^ 64)).toNat < 2 ^ 64 := by
        omega
      rw [Nat.mod_eq_of_lt hlt]

private theorem nat_and_byte_slice (x k : Nat) :
    x &&& (255 * 2 ^ k) = (x / 2 ^ k % 256) * 2 ^ k := by
  apply Nat.eq_of_testBit_eq
  intro j
  rw [Nat.testBit_and]
  have hmask : (255 * 2 ^ k).testBit j = decide (k ≤ j ∧ j < k + 8) := by
    have h1 := Nat.testBit_two_pow_mul_add 255 (Nat.two_pow_pos k) j
    have h2 : (255 : Nat).testBit (j - k) = decide (j - k < 8) := by
      have : (255 : Nat) = 2 ^ 8 - 1 := by decide
      rw [this, Nat.testBit_two_pow_sub_one]
    rw [Nat.mul_comm, ← Nat.add_zero (2 ^ k * 255), h1, h2]
    by_cases hj : j < k
    · have hf : decide (k ≤ j ∧ j < k + 8) = false := decide_eq_false (by omega)
      simp [hj, hf]
    · simp only [hj, ↓reduceIte]
      apply Bool.eq_iff_iff.mpr
      simp only [decide_eq_true_eq]
      omega
  have hrhs : ((x / 2 ^ k % 256) * 2 ^ k).testBit j =
      if j < k then false else (x / 2 ^ k % 256).testBit (j - k) := by
    have h1 := Nat.testBit_two_pow_mul_add (x / 2 ^ k % 256) (Nat.two_pow_pos k) j
    simpa [Nat.mul_comm] using h1
  rw [hmask, hrhs]
  by_cases hj : j < k
  · have hf : decide (k ≤ j ∧ j < k + 8) = false := decide_eq_false (by omega)
    simp [hj, hf]
  · simp only [hj, ↓reduceIte]
    by_cases hhi : j < k + 8
    · have ht : decide (k ≤ j ∧ j < k + 8) = true := decide_eq_true ⟨by omega, hhi⟩
      rw [ht, Bool.and_true]
      have hmod : (x / 2 ^ k % 256).testBit (j - k) = (x / 2 ^ k).testBit (j - k) := by
        rw [show (256 : Nat) = 2 ^ 8 by decide, Nat.testBit_mod_two_pow]
        have : j - k < 8 := by omega
        simp [this]
      rw [hmod, ← Nat.shiftRight_eq_div_pow, Nat.testBit_shiftRight]
      congr 1; omega
    · have hf : decide (k ≤ j ∧ j < k + 8) = false := decide_eq_false (by omega)
      rw [hf, Bool.and_false]
      symm
      apply Nat.testBit_lt_two_pow
      calc x / 2 ^ k % 256 < 2 ^ 8 := by omega
        _ ≤ 2 ^ (j - k) := Nat.pow_le_pow_right (by omega) (by omega)

private theorem bswap16_eq (x : UInt16) : bswap16Circuit x = bswap16Spec x := by
  apply u16_ext
  unfold bswap16Circuit bswap16Spec
  have hx := u16_lt x
  rw [UInt16.toNat_or, UInt16.toNat_shiftRight, UInt16.toNat_shiftLeft, UInt16.toNat_ofNat']
  have h8 : (8 : UInt16).toNat % 16 = 8 := by decide
  rw [h8, Nat.shiftRight_eq_div_pow, Nat.shiftLeft_eq]
  have hmul : x.toNat * 2 ^ 8 % 2 ^ 16 = (x.toNat % 256) * 2 ^ 8 := by omega
  rw [hmul, Nat.or_comm, nat_or_disjoint_high (x.toNat % 256) (x.toNat / 2 ^ 8) 8 (by omega)]
  have hlt : x.toNat % 256 * 256 + x.toNat / 256 % 256 < 2 ^ 16 := by omega
  rw [Nat.mod_eq_of_lt hlt]
  omega

private theorem bswap32_eq (x : UInt32) : bswap32Circuit x = bswap32Spec x := by
  apply u32_ext
  unfold bswap32Circuit bswap32Spec
  have hx := u32_lt x
  have hb0 : ((x &&& 0x000000ff) <<< 24).toNat = (x.toNat % 256) * 2 ^ 24 := by
    rw [UInt32.toNat_shiftLeft, UInt32.toNat_and]
    have hm : (0x000000ff : UInt32).toNat = 2 ^ 8 - 1 := by decide
    have hs : (24 : UInt32).toNat % 32 = 24 := by decide
    rw [hm, hs, Nat.and_two_pow_sub_one_eq_mod, Nat.shiftLeft_eq]
    exact Nat.mod_eq_of_lt (by omega)
  have hb1 : ((x &&& 0x0000ff00) <<< 8).toNat = (x.toNat / 256 % 256) * 2 ^ 16 := by
    rw [UInt32.toNat_shiftLeft, UInt32.toNat_and]
    have hs : (8 : UInt32).toNat % 32 = 8 := by decide
    have hm : (0x0000ff00 : UInt32).toNat = 255 * 2 ^ 8 := by decide
    rw [hs, hm, Nat.shiftLeft_eq, nat_and_byte_slice x.toNat 8]
    have hlt : x.toNat / 2 ^ 8 % 256 * 2 ^ 8 * 2 ^ 8 < 2 ^ 32 := by omega
    rw [Nat.mod_eq_of_lt hlt]
    omega
  have hb2 : ((x &&& 0x00ff0000) >>> 8).toNat = (x.toNat / 65536 % 256) * 2 ^ 8 := by
    rw [UInt32.toNat_shiftRight, UInt32.toNat_and]
    have hs : (8 : UInt32).toNat % 32 = 8 := by decide
    have hm : (0x00ff0000 : UInt32).toNat = 255 * 2 ^ 16 := by decide
    rw [hs, hm, Nat.shiftRight_eq_div_pow, nat_and_byte_slice x.toNat 16]
    omega
  have hb3 : ((x &&& 0xff000000) >>> 24).toNat = x.toNat / 16777216 % 256 := by
    rw [UInt32.toNat_shiftRight, UInt32.toNat_and]
    have hs : (24 : UInt32).toNat % 32 = 24 := by decide
    have hm : (0xff000000 : UInt32).toNat = 255 * 2 ^ 24 := by decide
    rw [hs, hm, Nat.shiftRight_eq_div_pow, nat_and_byte_slice x.toNat 24]
    omega
  rw [UInt32.toNat_or, UInt32.toNat_or, UInt32.toNat_or, hb0, hb1, hb2, hb3, UInt32.toNat_ofNat']
  have h12 : (x.toNat % 256 * 2 ^ 24) ||| (x.toNat / 256 % 256 * 2 ^ 16) =
      x.toNat % 256 * 2 ^ 24 + x.toNat / 256 % 256 * 2 ^ 16 :=
    nat_or_disjoint_high (x.toNat % 256) (x.toNat / 256 % 256 * 2 ^ 16) 24 (by omega)
  rw [h12]
  have h123 : (x.toNat % 256 * 2 ^ 24 + x.toNat / 256 % 256 * 2 ^ 16) ||| (x.toNat / 65536 % 256 * 2 ^ 8) =
      x.toNat % 256 * 2 ^ 24 + x.toNat / 256 % 256 * 2 ^ 16 + x.toNat / 65536 % 256 * 2 ^ 8 := by
    have hfac : x.toNat % 256 * 2 ^ 24 + x.toNat / 256 % 256 * 2 ^ 16 =
        (x.toNat % 256 * 256 + x.toNat / 256 % 256) * 2 ^ 16 := by omega
    rw [hfac, nat_or_disjoint_high _ _ 16 (by omega)]
  rw [h123]
  have h1234 :
      (x.toNat % 256 * 2 ^ 24 + x.toNat / 256 % 256 * 2 ^ 16 + x.toNat / 65536 % 256 * 2 ^ 8) |||
        (x.toNat / 16777216 % 256) =
      x.toNat % 256 * 2 ^ 24 + x.toNat / 256 % 256 * 2 ^ 16 +
        x.toNat / 65536 % 256 * 2 ^ 8 + x.toNat / 16777216 % 256 := by
    have hfac : x.toNat % 256 * 2 ^ 24 + x.toNat / 256 % 256 * 2 ^ 16 + x.toNat / 65536 % 256 * 2 ^ 8 =
        (x.toNat % 256 * 65536 + x.toNat / 256 % 256 * 256 + x.toNat / 65536 % 256) * 2 ^ 8 := by omega
    rw [hfac, nat_or_disjoint_high _ _ 8 (by omega)]
  rw [h1234]
  have hlt : x.toNat % 256 * 16777216 + x.toNat / 256 % 256 * 65536 +
      x.toNat / 65536 % 256 * 256 + x.toNat / 16777216 % 256 < 2 ^ 32 := by omega
  rw [Nat.mod_eq_of_lt hlt]

private theorem bswap64_eq (x : UInt64) : bswap64Circuit x = bswap64Spec x := by
  apply u64_ext
  unfold bswap64Circuit bswap64Spec
  dsimp only
  have hlo_arg : (x &&& 0xffffffff).toUInt32 = UInt32.ofNat (x.toNat % 2 ^ 32) := by
    apply u32_ext
    rw [UInt64.toNat_toUInt32, UInt64.toNat_and, UInt32.toNat_ofNat']
    have hm : (0xffffffff : UInt64).toNat = 2 ^ 32 - 1 := by decide
    rw [hm, Nat.and_two_pow_sub_one_eq_mod, Nat.mod_mod]
  have hhi_arg : (x >>> 32).toUInt32 = UInt32.ofNat (x.toNat / 2 ^ 32) := by
    apply u32_ext
    rw [UInt64.toNat_toUInt32, UInt64.toNat_shiftRight, UInt32.toNat_ofNat']
    have h32 : (32 : UInt64).toNat % 64 = 32 := by decide
    rw [h32, Nat.shiftRight_eq_div_pow]
  rw [hlo_arg, hhi_arg, bswap32_eq, bswap32_eq]
  rw [UInt64.toNat_or, UInt64.toNat_shiftLeft, UInt32.toNat_toUInt64, UInt32.toNat_toUInt64,
      UInt64.toNat_ofNat']
  have h32 : (32 : UInt64).toNat % 64 = 32 := by decide
  have hlo_lt := u32_lt (bswap32Spec (UInt32.ofNat (x.toNat % 2 ^ 32)))
  have hhi_lt := u32_lt (bswap32Spec (UInt32.ofNat (x.toNat / 2 ^ 32)))
  rw [h32, Nat.shiftLeft_eq]
  rw [Nat.mod_eq_of_lt (by omega : (bswap32Spec (UInt32.ofNat (x.toNat % 2 ^ 32))).toNat * 2 ^ 32 < 2 ^ 64)]
  rw [nat_or_disjoint_high _ _ 32 hhi_lt]
  exact (Nat.mod_eq_of_lt (by omega)).symm

private theorem tdiv_4096_bounds (z : Int) :
    (-1 ≤ Int.tdiv z 4096 ∧ Int.tdiv z 4096 < 65) ↔ (-8191 ≤ z ∧ z ≤ 266239) := by
  rw [Int.tdiv_eq_ediv]
  have hsign : (4096 : Int).sign = 1 := by decide
  rw [hsign]
  by_cases h : 0 ≤ z ∨ (4096 : Int) ∣ z
  · simp only [h, ↓reduceIte, Int.add_zero]
    rcases h with hnn | hdvd
    · omega
    · rcases hdvd with ⟨k, hk⟩
      subst hk
      omega
  · simp only [h, ↓reduceIte]
    have hneg : z < 0 := by omega
    have hndvd : ¬ ((4096 : Int) ∣ z) := fun hc => h (Or.inr hc)
    have hmod_ne : z % 4096 ≠ 0 := by
      intro h0
      exact hndvd (Int.dvd_of_emod_eq_zero h0)
    omega

private theorem memFault_eq (vmAddr : UInt64) : memFaultCircuit vmAddr = memFaultSpec vmAddr := by
  unfold memFaultCircuit memFaultSpec toInt64 MM_STACK_LO MM_STACK_HI MM_STACK_START_NAT
  have hv := u64_lt vmAddr
  have hlo_n : (0x1ffffe001 : UInt64).toNat = 0x1ffffe001 := by decide
  have hhi_n : (0x200040fff : UInt64).toNat = 0x200040fff := by decide
  have hcond :
      (decide ((0x1ffffe001 : UInt64) ≤ vmAddr) && decide (vmAddr ≤ (0x200040fff : UInt64))) =
      decide (-1 ≤ Int.tdiv (if (if vmAddr.toNat < 2 ^ 63 then (vmAddr.toNat : Int)
                                 else (vmAddr.toNat : Int) - 2 ^ 64) - ((0x200000000 : Nat) : Int) < -(2 ^ 63 : Int)
                             then -(2 ^ 63 : Int)
                             else (if vmAddr.toNat < 2 ^ 63 then (vmAddr.toNat : Int)
                                   else (vmAddr.toNat : Int) - 2 ^ 64) - ((0x200000000 : Nat) : Int)) 4096 ∧
              Int.tdiv (if (if vmAddr.toNat < 2 ^ 63 then (vmAddr.toNat : Int)
                            else (vmAddr.toNat : Int) - 2 ^ 64) - ((0x200000000 : Nat) : Int) < -(2 ^ 63 : Int)
                        then -(2 ^ 63 : Int)
                        else (if vmAddr.toNat < 2 ^ 63 then (vmAddr.toNat : Int)
                              else (vmAddr.toNat : Int) - 2 ^ 64) - ((0x200000000 : Nat) : Int)) 4096 < 65) := by
    apply Bool.eq_iff_iff.mpr
    simp only [Bool.and_eq_true, decide_eq_true_eq, tdiv_4096_bounds]
    have hle1 : ((0x1ffffe001 : UInt64) ≤ vmAddr) ↔ 0x1ffffe001 ≤ vmAddr.toNat := by
      show (0x1ffffe001 : UInt64).toNat ≤ vmAddr.toNat ↔ _; rw [hlo_n]
    have hle2 : (vmAddr ≤ (0x200040fff : UInt64)) ↔ vmAddr.toNat ≤ 0x200040fff := by
      show vmAddr.toNat ≤ (0x200040fff : UInt64).toNat ↔ _; rw [hhi_n]
    rw [hle1, hle2]
    by_cases hsign : vmAddr.toNat < 2 ^ 63
    · simp only [hsign, ↓reduceIte]
      have hnosat : ¬ ((vmAddr.toNat : Int) - ((0x200000000 : Nat) : Int) < -(2 ^ 63 : Int)) := by omega
      simp only [hnosat, ↓reduceIte]
      omega
    · simp only [hsign, ↓reduceIte]
      split <;> omega
  dsimp only
  simp only [hcond]

private theorem inRegion_eq_for_valid (vmAddr base : UInt64) (regionLen w : Nat)
    (hw : w ≤ regionLen) (hr : regionLen < 2 ^ 64) :
    inRegionCircuit vmAddr base regionLen w = inRegionSpec vmAddr base regionLen w := by
  unfold inRegionCircuit inRegionSpec
  apply Bool.eq_iff_iff.mpr
  simp only [Bool.and_eq_true, decide_eq_true_eq]
  have h1 : (base ≤ vmAddr) ↔ base.toNat ≤ vmAddr.toNat := Iff.rfl
  have h2 : (vmAddr - base ≤ UInt64.ofNat (regionLen - w)) ↔
      (vmAddr - base).toNat ≤ (UInt64.ofNat (regionLen - w)).toNat := Iff.rfl
  rw [h1, h2, UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega : regionLen - w < 2 ^ 64)]
  constructor
  · rintro ⟨hle, hsub⟩
    have hv := u64_lt vmAddr
    have hb := u64_lt base
    have hsub_eq : (vmAddr - base).toNat = vmAddr.toNat - base.toNat := by
      rw [UInt64.toNat_sub_of_le vmAddr base hle]
    rw [hsub_eq] at hsub
    exact ⟨hle, by omega⟩
  · rintro ⟨hle, hle2⟩
    have hsub_eq : (vmAddr - base).toNat = vmAddr.toNat - base.toNat := by
      rw [UInt64.toNat_sub_of_le vmAddr base hle]
    rw [hsub_eq]
    exact ⟨hle, by omega⟩

private theorem memLoad_eq (prog mem : List UInt8) (vmAddr : UInt64) (w : Nat)
    (hw1 : w ≤ PROG_LEN) (hw2 : w ≤ MEM_LEN) :
    memLoad circuitOps prog mem vmAddr w = memLoad specOps prog mem vmAddr w := by
  unfold memLoad circuitOps specOps
  dsimp only
  simp only [inRegion_eq_for_valid vmAddr MM_BYTECODE_START PROG_LEN w hw1 (by decide),
             inRegion_eq_for_valid vmAddr MM_INPUT_START MEM_LEN w hw2 (by decide),
             memFault_eq vmAddr]

private theorem memStore_eq (mem : List UInt8) (vmAddr : UInt64) (w : Nat) (val : UInt64)
    (hw : w ≤ MEM_LEN) :
    memStore circuitOps mem vmAddr w val = memStore specOps mem vmAddr w val := by
  unfold memStore circuitOps specOps
  dsimp only
  simp only [inRegion_eq_for_valid vmAddr MM_INPUT_START MEM_LEN w hw (by decide),
             memFault_eq vmAddr]

theorem circuit_step_eq_spec_step : circuit_step = spec_step := by
  funext st
  unfold circuit_step spec_step stepWith
  have hsext16 : circuitOps.sext16 = specOps.sext16 := funext sext16_eq
  have hsext32 : circuitOps.sext32 = specOps.sext32 := funext sext32_eq
  have harsh32 : circuitOps.arsh32 = specOps.arsh32 := funext fun x => funext fun s => arsh32_eq x s
  have harsh64 : circuitOps.arsh64 = specOps.arsh64 := funext fun x => funext fun s => arsh64_eq x s
  have hslt64  : circuitOps.slt64  = specOps.slt64  := funext fun a => funext fun b => slt64_eq a b
  have hbs16   : circuitOps.bswap16 = specOps.bswap16 := funext bswap16_eq
  have hbs32   : circuitOps.bswap32 = specOps.bswap32 := funext bswap32_eq
  have hbs64   : circuitOps.bswap64 = specOps.bswap64 := funext bswap64_eq
  have hml1 : ∀ p m a, memLoad circuitOps p m a 1 = memLoad specOps p m a 1 :=
    fun p m a => memLoad_eq p m a 1 (by decide) (by decide)
  have hml2 : ∀ p m a, memLoad circuitOps p m a 2 = memLoad specOps p m a 2 :=
    fun p m a => memLoad_eq p m a 2 (by decide) (by decide)
  have hml4 : ∀ p m a, memLoad circuitOps p m a 4 = memLoad specOps p m a 4 :=
    fun p m a => memLoad_eq p m a 4 (by decide) (by decide)
  have hml8 : ∀ p m a, memLoad circuitOps p m a 8 = memLoad specOps p m a 8 :=
    fun p m a => memLoad_eq p m a 8 (by decide) (by decide)
  have hms1 : ∀ m a v, memStore circuitOps m a 1 v = memStore specOps m a 1 v :=
    fun m a v => memStore_eq m a 1 v (by decide)
  have hms2 : ∀ m a v, memStore circuitOps m a 2 v = memStore specOps m a 2 v :=
    fun m a v => memStore_eq m a 2 v (by decide)
  have hms4 : ∀ m a v, memStore circuitOps m a 4 v = memStore specOps m a 4 v :=
    fun m a v => memStore_eq m a 4 v (by decide)
  have hms8 : ∀ m a v, memStore circuitOps m a 8 v = memStore specOps m a 8 v :=
    fun m a v => memStore_eq m a 8 v (by decide)
  simp only [hsext16, hsext32, harsh32, harsh64, hslt64, hbs16, hbs32, hbs64,
             hml1, hml2, hml4, hml8, hms1, hms2, hms4, hms8]

end Leanify.Solana.Sbpf
