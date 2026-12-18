use sha2::{Digest, Sha256};
use solana_compute_budget::compute_budget_limits::ComputeBudgetLimits;
use solana_fee::{calculate_signature_fee, SignatureCounts};
use solana_fee_structure::FeeDetails;
use solana_sbpf::{
    ebpf,
    elf::Executable,
    error::{EbpfError, ProgramResult},
    interpreter::Interpreter,
    memory_region::{MemoryMapping, MemoryRegion},
    program::{BuiltinProgram, FunctionRegistry, SBPFVersion},
    vm::{CallFrame, Config, ContextObject, EbpfVm},
};
use std::env;
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::Path;
use std::ptr;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Constants matching leanify/fw/steps/solana/ and leanify/solana/*.lean
// ---------------------------------------------------------------------------

const SBPF_INPUT_LEN: usize = 192;
const SBPF_PROG_LEN: usize = 16; // 2 instructions (supports LDDW at pc=0)
const SBPF_MEM_LEN: usize = 64;

const FEE_INPUT_LEN: usize = 52;
const LAMPORT_MAX_ACCOUNTS: usize = 256;

const ERR_VERIFIER: u64 = 16; // EbpfError::VerifierError discriminant

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn read_vectors(path: &str) -> Vec<Vec<u8>> {
    let mut f = File::open(path).expect("open vectors file");
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).expect("read vectors file");
    assert!(buf.len() >= 4, "truncated vector header");
    let count = read_u32_le(&buf, 0) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        assert!(pos + 4 <= buf.len(), "truncated record length");
        let len = read_u32_le(&buf, pos) as usize;
        pos += 4;
        assert!(pos + len <= buf.len(), "truncated record payload");
        out.push(buf[pos..pos + len].to_vec());
        pos += len;
    }
    assert_eq!(pos, buf.len(), "trailing bytes in vector file");
    out
}

fn write_vectors(path: &Path, vecs: &[Vec<u8>]) {
    let f = File::create(path).expect("create vectors file");
    let mut w = BufWriter::new(f);
    w.write_all(&(vecs.len() as u32).to_le_bytes()).unwrap();
    for v in vecs {
        w.write_all(&(v.len() as u32).to_le_bytes()).unwrap();
        w.write_all(v).unwrap();
    }
    w.flush().unwrap();
}

// ---------------------------------------------------------------------------
// Slice 1: sBPF Legacy (V0) Instruction Step via solana-sbpf 0.29.0
// ---------------------------------------------------------------------------

struct SingleStepContext {
    remaining: u64,
    memory_mapping: MemoryMapping,
}

impl ContextObject for SingleStepContext {
    fn consume(&mut self, amount: u64) {
        self.remaining = self.remaining.saturating_sub(amount);
    }

    fn get_remaining(&self) -> u64 {
        self.remaining
    }

    fn active_mapping_ptr(&mut self) -> ptr::NonNull<MemoryMapping> {
        ptr::NonNull::from(&self.memory_mapping)
    }
}

fn sbpf_verifier_precheck(pc: u64, prog: &[u8; SBPF_PROG_LEN]) -> Option<u64> {
    let pc_idx = pc as usize;
    if pc_idx * ebpf::INSN_SIZE >= SBPF_PROG_LEN {
        return None; // let Interpreter::step return ExecutionOverrun (6)
    }
    let insn = ebpf::get_insn_unchecked(prog, pc_idx);
    // Verifier-enforced preconditions that Interpreter::step assumes unchecked:
    // 1. Register indices must be <= 10 (r11 is PC, >=12 panics in reg[dst]/reg[src]).
    if insn.dst > 10 || insn.src > 10 {
        return Some(ERR_VERIFIER);
    }
    // 2. LDDW requires a following instruction slot (pc + 1 < prog_insns).
    if insn.opc == ebpf::LD_DW_IMM && (pc_idx + 1) * ebpf::INSN_SIZE >= SBPF_PROG_LEN {
        return Some(ERR_VERIFIER);
    }
    // 3. Immediate DIV/MOD with imm == 0 is rejected statically by RequisiteVerifier.
    if matches!(
        insn.opc,
        ebpf::DIV32_IMM | ebpf::MOD32_IMM | ebpf::DIV64_IMM | ebpf::MOD64_IMM
    ) && (insn.imm as u32) == 0
    {
        return Some(ERR_VERIFIER);
    }
    // 4. CALL_REG is outside the single-frame pure instruction slice.
    if insn.opc == ebpf::CALL_REG {
        return Some(ERR_VERIFIER);
    }
    None
}

fn run_sbpf_one(input: &[u8]) -> String {
    assert_eq!(input.len(), SBPF_INPUT_LEN, "sbpf input must be 192 bytes");
    let hash = sha256_hex(input);

    let mut regs = [0u64; 12];
    for i in 0..12 {
        regs[i] = read_u64_le(input, i * 8);
    }
    let due_insn_count = read_u64_le(input, 96);
    let instruction_meter = read_u64_le(input, 104);
    let mut prog = [0u8; SBPF_PROG_LEN];
    prog.copy_from_slice(&input[112..128]);
    let mut mem = [0u8; SBPF_MEM_LEN];
    mem.copy_from_slice(&input[128..192]);

    // Check instruction meter first (matches interpreter.rs:202)
    let (status, err_code, ret_val, out_regs) = if due_insn_count >= instruction_meter {
        (2u8, EbpfError::ExceededMaxInstructions.discriminant(), 0u64, regs)
    } else if regs[11] >= (SBPF_PROG_LEN / ebpf::INSN_SIZE) as u64 {
        (2u8, EbpfError::ExecutionOverrun.discriminant(), 0u64, regs)
    } else if let Some(verr) = sbpf_verifier_precheck(regs[11], &prog) {
        (2u8, verr, 0u64, regs)
    } else {
        let config = Config {
            max_call_depth: 64,
            stack_frame_size: 4096,
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let loader = Arc::new(BuiltinProgram::<SingleStepContext>::new_loader(config));
        let executable = Executable::<SingleStepContext>::from_text_bytes(
            &prog,
            loader.clone(),
            SBPFVersion::V0,
            FunctionRegistry::default(),
        )
        .expect("from_text_bytes");

        let regions = vec![
            MemoryRegion::new(&prog as *const [u8; SBPF_PROG_LEN], ebpf::MM_BYTECODE_START),
            MemoryRegion::new(&mut mem as *mut [u8; SBPF_MEM_LEN], ebpf::MM_INPUT_START),
        ];
        let memory_mapping =
            unsafe { MemoryMapping::new(regions, executable.get_config(), SBPFVersion::V0) }
                .expect("MemoryMapping::new");

        let mut ctx = SingleStepContext {
            remaining: instruction_meter,
            memory_mapping,
        };
        let mut vm = EbpfVm::new(loader, SBPFVersion::V0, &mut ctx, 0);
        vm.previous_instruction_meter = instruction_meter;
        vm.due_insn_count = due_insn_count;
        vm.registers = regs;
        let mut call_frames = vec![CallFrame::default(); 64];

        let (st, ec, rv, final_regs) = {
            let mut interp = Interpreter::new(&mut vm, &executable, regs, &mut call_frames);
            let cont = interp.step();
            let final_regs = interp.reg;
            if cont {
                (0u8, 0u64, 0u64, final_regs)
            } else {
                match &vm.program_result {
                    ProgramResult::Ok(v) => (1u8, 0u64, *v, final_regs),
                    ProgramResult::Err(e) => (2u8, e.discriminant(), 0u64, final_regs),
                }
            }
        };
        (st, ec, rv, final_regs)
    };

    let mut out = String::with_capacity(420);
    use std::fmt::Write as _;
    let _ = write!(
        &mut out,
        "sbpf sha256={} st={} err={} ret={:016x} regs=",
        hash, status, err_code, ret_val
    );
    for r in out_regs {
        let _ = write!(&mut out, "{:016x}", r);
    }
    out.push_str(" mem=");
    for b in mem {
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

// ---------------------------------------------------------------------------
// Slice 2: Agave Fee Function via solana-fee 4.4.2 + solana-compute-budget 4.4.2
// ---------------------------------------------------------------------------

fn run_fee_one(input: &[u8]) -> String {
    assert_eq!(input.len(), FEE_INPUT_LEN, "fee input must be 52 bytes");
    let hash = sha256_hex(input);

    let num_transaction_signatures = read_u64_le(input, 0);
    let num_ed25519_signatures = read_u64_le(input, 8);
    let num_secp256k1_signatures = read_u64_le(input, 16);
    let num_secp256r1_signatures = read_u64_le(input, 24);
    let lamports_per_signature = read_u64_le(input, 32);
    let compute_unit_price = read_u64_le(input, 40);
    let compute_unit_limit = read_u32_le(input, 48);

    // Pinned Agave functions:
    // 1. solana_fee::calculate_signature_fee (solana-fee 4.4.2)
    let sig_fee = calculate_signature_fee(
        SignatureCounts {
            num_transaction_signatures,
            num_ed25519_signatures,
            num_secp256k1_signatures,
            num_secp256r1_signatures,
        },
        lamports_per_signature,
    );

    // 2. ComputeBudgetLimits::get_prioritization_fee (solana-compute-budget 4.4.2)
    let cbl = ComputeBudgetLimits {
        compute_unit_limit,
        compute_unit_price,
        ..ComputeBudgetLimits::default()
    };
    let prio_fee = cbl.get_prioritization_fee();

    // 3. FeeDetails::new(sig_fee, prio_fee).total_fee() (solana-fee-structure 4.1.0)
    let total_fee = FeeDetails::new(sig_fee, prio_fee).total_fee();

    format!(
        "fee sha256={} sig={} prio={} total={}",
        hash, sig_fee, prio_fee, total_fee
    )
}

// ---------------------------------------------------------------------------
// Slice 3: Lamport Conservation (exact u128 sums, solana-transaction-context 4.4.2)
// ---------------------------------------------------------------------------

fn run_lamport_one(input: &[u8]) -> String {
    assert!(input.len() >= 4, "lamport input too short");
    let n = read_u32_le(input, 0) as usize;
    assert!(n <= LAMPORT_MAX_ACCOUNTS, "n exceeds max accounts");
    assert_eq!(input.len(), 4 + 16 * n, "lamport input length mismatch");
    let hash = sha256_hex(input);

    let mut pre_sum: u128 = 0;
    let mut post_sum: u128 = 0;
    let mut delta_i128: i128 = 0;
    for i in 0..n {
        let pre = read_u64_le(input, 4 + i * 8);
        let post = read_u64_le(input, 4 + n * 8 + i * 8);
        pre_sum += pre as u128;
        post_sum += post as u128;
        delta_i128 = delta_i128
            .checked_add((post as i128) - (pre as i128))
            .expect("i128 delta overflow impossible for n <= 256");
    }
    let ok = pre_sum == post_sum;
    assert_eq!(ok, delta_i128 == 0, "u128 sum vs i128 delta mismatch");

    format!(
        "lamport sha256={} ok={} pre={:032x} post={:032x}",
        hash,
        if ok { 1 } else { 0 },
        pre_sum,
        post_sum
    )
}

// ---------------------------------------------------------------------------
// Deterministic PRNG & Vector Generator (20,480 sBPF, 2,500 fee, 2,500 lamport)
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        // SplitMix64
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_edge_u64(&mut self) -> u64 {
        const EDGES: [u64; 18] = [
            0,
            1,
            2,
            7,
            31,
            32,
            63,
            64,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0x1_0000_0000,
            0x7fff_ffff_ffff_ffff,
            0x8000_0000_0000_0000,
            0xffff_ffff_ffff_fffe,
            0xffff_ffff_ffff_ffff,
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
        ];
        if (self.next_u64() & 3) == 0 {
            EDGES[(self.next_u64() as usize) % EDGES.len()]
        } else {
            self.next_u64()
        }
    }
}

fn encode_sbpf_vec(
    regs: &[u64; 12],
    due: u64,
    meter: u64,
    prog: &[u8; 16],
    mem: &[u8; 64],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(SBPF_INPUT_LEN);
    for r in regs {
        v.extend_from_slice(&r.to_le_bytes());
    }
    v.extend_from_slice(&due.to_le_bytes());
    v.extend_from_slice(&meter.to_le_bytes());
    v.extend_from_slice(prog);
    v.extend_from_slice(mem);
    v
}

fn encode_insn(opc: u8, dst: u8, src: u8, off: i16, imm: i32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0] = opc;
    b[1] = (dst & 0x0f) | ((src & 0x0f) << 4);
    b[2..4].copy_from_slice(&off.to_le_bytes());
    b[4..8].copy_from_slice(&imm.to_le_bytes());
    b
}

fn generate_sbpf_vectors() -> Vec<Vec<u8>> {
    let mut rng = Rng::new(0x501a_aa01_0000_0001);
    let mut vecs = Vec::with_capacity(20_480);

    // Complete list of legacy SBPF V0 opcodes covered:
    let alu32_ops: [u8; 27] = [
        ebpf::ADD32_IMM,
        ebpf::ADD32_REG,
        ebpf::SUB32_IMM,
        ebpf::SUB32_REG,
        ebpf::MUL32_IMM,
        ebpf::MUL32_REG,
        ebpf::DIV32_IMM,
        ebpf::DIV32_REG,
        ebpf::OR32_IMM,
        ebpf::OR32_REG,
        ebpf::AND32_IMM,
        ebpf::AND32_REG,
        ebpf::LSH32_IMM,
        ebpf::LSH32_REG,
        ebpf::RSH32_IMM,
        ebpf::RSH32_REG,
        ebpf::NEG32,
        ebpf::MOD32_IMM,
        ebpf::MOD32_REG,
        ebpf::XOR32_IMM,
        ebpf::XOR32_REG,
        ebpf::MOV32_IMM,
        ebpf::MOV32_REG,
        ebpf::ARSH32_IMM,
        ebpf::ARSH32_REG,
        ebpf::LE,
        ebpf::BE,
    ];
    let alu64_ops: [u8; 25] = [
        ebpf::ADD64_IMM,
        ebpf::ADD64_REG,
        ebpf::SUB64_IMM,
        ebpf::SUB64_REG,
        ebpf::MUL64_IMM,
        ebpf::MUL64_REG,
        ebpf::DIV64_IMM,
        ebpf::DIV64_REG,
        ebpf::OR64_IMM,
        ebpf::OR64_REG,
        ebpf::AND64_IMM,
        ebpf::AND64_REG,
        ebpf::LSH64_IMM,
        ebpf::LSH64_REG,
        ebpf::RSH64_IMM,
        ebpf::RSH64_REG,
        ebpf::NEG64,
        ebpf::MOD64_IMM,
        ebpf::MOD64_REG,
        ebpf::XOR64_IMM,
        ebpf::XOR64_REG,
        ebpf::MOV64_IMM,
        ebpf::MOV64_REG,
        ebpf::ARSH64_IMM,
        ebpf::ARSH64_REG,
    ];
    let jmp_ops: [u8; 23] = [
        ebpf::JA,
        ebpf::JEQ64_IMM,
        ebpf::JEQ64_REG,
        ebpf::JGT64_IMM,
        ebpf::JGT64_REG,
        ebpf::JGE64_IMM,
        ebpf::JGE64_REG,
        ebpf::JSET64_IMM,
        ebpf::JSET64_REG,
        ebpf::JNE64_IMM,
        ebpf::JNE64_REG,
        ebpf::JSGT64_IMM,
        ebpf::JSGT64_REG,
        ebpf::JSGE64_IMM,
        ebpf::JSGE64_REG,
        ebpf::JLT64_IMM,
        ebpf::JLT64_REG,
        ebpf::JLE64_IMM,
        ebpf::JLE64_REG,
        ebpf::JSLT64_IMM,
        ebpf::JSLT64_REG,
        ebpf::JSLE64_IMM,
        ebpf::JSLE64_REG,
    ];
    let mem_ops: [u8; 12] = [
        ebpf::LD_B_REG,
        ebpf::LD_H_REG,
        ebpf::LD_W_REG,
        ebpf::LD_DW_REG,
        ebpf::ST_B_IMM,
        ebpf::ST_H_IMM,
        ebpf::ST_W_IMM,
        ebpf::ST_DW_IMM,
        ebpf::ST_B_REG,
        ebpf::ST_H_REG,
        ebpf::ST_W_REG,
        ebpf::ST_DW_REG,
    ];

    let make_rand_state = |rng: &mut Rng| -> ([u64; 12], [u8; 64]) {
        let mut regs = [0u64; 12];
        for r in regs.iter_mut().take(11) {
            *r = rng.next_edge_u64();
        }
        regs[11] = rng.next_u64() & 1; // pc = 0 or 1
        let mut mem = [0u8; 64];
        for chunk in mem.chunks_exact_mut(8) {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        (regs, mem)
    };

    // 1. ALU32: 27 * 220 = 5,940 vectors
    for &opc in &alu32_ops {
        for i in 0..220 {
            let (mut regs, mem) = make_rand_state(&mut rng);
            let dst = (rng.next_u64() % 11) as u8;
            let src = (rng.next_u64() % 11) as u8;
            let mut imm = rng.next_edge_u64() as i32;
            if opc == ebpf::LE || opc == ebpf::BE {
                imm = match i % 5 {
                    0 => 16,
                    1 => 32,
                    2 => 64,
                    3 => 8,  // invalid -> InvalidInstruction (13)
                    _ => 0,  // invalid -> InvalidInstruction (13)
                };
            } else if matches!(opc, ebpf::DIV32_REG | ebpf::MOD32_REG) && (i % 6 == 0) {
                // Force 32-bit zero (including upper bits nonzero!) -> DivideByZero (4)
                regs[src as usize] = rng.next_u64() & 0xffff_ffff_0000_0000;
            } else if matches!(opc, ebpf::DIV32_IMM | ebpf::MOD32_IMM) && (i % 20 == 0) {
                imm = 0; // VerifierError (16)
            }
            let pc = regs[11] as usize;
            let mut prog = [0u8; 16];
            let insn = encode_insn(opc, dst, src, 0, imm);
            prog[pc * 8..(pc + 1) * 8].copy_from_slice(&insn);
            vecs.push(encode_sbpf_vec(&regs, 0, 100, &prog, &mem));
        }
    }

    // 2. ALU64: 25 * 220 = 5,500 vectors
    for &opc in &alu64_ops {
        for i in 0..220 {
            let (mut regs, mem) = make_rand_state(&mut rng);
            let dst = (rng.next_u64() % 11) as u8;
            let src = (rng.next_u64() % 11) as u8;
            let mut imm = rng.next_edge_u64() as i32;
            if matches!(opc, ebpf::DIV64_REG | ebpf::MOD64_REG) && (i % 6 == 0) {
                regs[src as usize] = 0; // DivideByZero (4)
            } else if matches!(opc, ebpf::DIV64_IMM | ebpf::MOD64_IMM) && (i % 20 == 0) {
                imm = 0; // VerifierError (16)
            }
            let pc = regs[11] as usize;
            let mut prog = [0u8; 16];
            let insn = encode_insn(opc, dst, src, 0, imm);
            prog[pc * 8..(pc + 1) * 8].copy_from_slice(&insn);
            vecs.push(encode_sbpf_vec(&regs, 0, 100, &prog, &mem));
        }
    }

    // 3. JMP64: 23 * 180 = 4,140 vectors
    for &opc in &jmp_ops {
        for i in 0..180 {
            let (mut regs, mem) = make_rand_state(&mut rng);
            let dst = (rng.next_u64() % 11) as u8;
            let src = (rng.next_u64() % 11) as u8;
            let imm = rng.next_edge_u64() as i32;
            if i % 5 == 0 {
                // Force equality / boundary comparison
                regs[dst as usize] = imm as i64 as u64;
                regs[src as usize] = regs[dst as usize];
            } else if i % 5 == 1 {
                regs[src as usize] = regs[dst as usize].wrapping_add(1);
            }
            let off = ((rng.next_u64() % 31) as i16) - 15;
            let pc = regs[11] as usize;
            let mut prog = [0u8; 16];
            let insn = encode_insn(opc, dst, src, off, imm);
            prog[pc * 8..(pc + 1) * 8].copy_from_slice(&insn);
            vecs.push(encode_sbpf_vec(&regs, 0, 100, &prog, &mem));
        }
    }

    // 4. LDX / ST / STX: 12 * 250 = 3,000 vectors (valid RW, valid RO load, RO store fault, OOB fault, stack fault)
    for &opc in &mem_ops {
        let is_load = matches!(
            opc,
            ebpf::LD_B_REG | ebpf::LD_H_REG | ebpf::LD_W_REG | ebpf::LD_DW_REG
        );
        for i in 0..250 {
            let (mut regs, mem) = make_rand_state(&mut rng);
            let dst = (rng.next_u64() % 11) as u8;
            let src = (rng.next_u64() % 11) as u8;
            let base_reg = if is_load { src } else { dst } as usize;
            let imm = rng.next_edge_u64() as i32;
            let off: i16;
            match i % 10 {
                0..=5 => {
                    // Valid address inside RW input region [0x4_0000_0000, 0x4_0000_0040)
                    let target_off = (rng.next_u64() % 64) as i64;
                    off = ((rng.next_u64() % 33) as i16) - 16;
                    regs[base_reg] =
                        (ebpf::MM_INPUT_START as i64 + target_off - off as i64) as u64;
                }
                6 => {
                    // Address inside RO bytecode region [0x1_0000_0000, 0x1_0000_0010):
                    // Succeeds on LDX, faults with AccessViolation (11) on ST/STX!
                    let target_off = (rng.next_u64() % 16) as i64;
                    off = ((rng.next_u64() % 9) as i16) - 4;
                    regs[base_reg] =
                        (ebpf::MM_BYTECODE_START as i64 + target_off - off as i64) as u64;
                }
                7 => {
                    // Straddling end of RW region -> AccessViolation (11)
                    off = (rng.next_u64() % 10) as i16;
                    regs[base_reg] = ebpf::MM_INPUT_START + 60;
                }
                8 => {
                    // Stack region [0x2_0000_0000 - 4096 .. + 65*4096) -> StackAccessViolation (12)
                    off = ((rng.next_u64() % 17) as i16) - 8;
                    regs[base_reg] = ebpf::MM_STACK_START + (rng.next_u64() % (64 * 4096));
                }
                _ => {
                    // Unmapped region -> AccessViolation (11)
                    off = rng.next_u64() as i16;
                    regs[base_reg] = 0x5_0000_0000 + (rng.next_u64() & 0xffff);
                }
            }
            let pc = regs[11] as usize;
            let mut prog = [0u8; 16];
            let insn = encode_insn(opc, dst, src, off, imm);
            prog[pc * 8..(pc + 1) * 8].copy_from_slice(&insn);
            vecs.push(encode_sbpf_vec(&regs, 0, 100, &prog, &mem));
        }
    }

    // 5. LDDW: 500 vectors (valid at pc=0 + truncated at pc=1 -> VerifierError 16)
    for i in 0..500 {
        let (mut regs, mem) = make_rand_state(&mut rng);
        let dst = (rng.next_u64() % 11) as u8;
        let lo = rng.next_edge_u64() as i32;
        let hi = rng.next_edge_u64() as i32;
        regs[11] = if i % 10 == 0 { 1 } else { 0 };
        let mut prog = [0u8; 16];
        if regs[11] == 0 {
            prog[0..8].copy_from_slice(&encode_insn(ebpf::LD_DW_IMM, dst, 0, 0, lo));
            prog[8..16].copy_from_slice(&encode_insn(0, 0, 0, 0, hi));
        } else {
            prog[8..16].copy_from_slice(&encode_insn(ebpf::LD_DW_IMM, dst, 0, 0, lo));
        }
        vecs.push(encode_sbpf_vec(&regs, 0, 100, &prog, &mem));
    }

    // 6. EXIT: 400 vectors (including meter boundary due=0,meter=1 and due=1,meter=1)
    for i in 0..400 {
        let (regs, mem) = make_rand_state(&mut rng);
        let pc = regs[11] as usize;
        let mut prog = [0u8; 16];
        prog[pc * 8..(pc + 1) * 8].copy_from_slice(&encode_insn(ebpf::EXIT, 0, 0, 0, 0));
        let (due, meter) = if i % 8 == 0 {
            (5, 5) // ExceededMaxInstructions (8)
        } else if i % 8 == 1 {
            (4, 5) // Exact last allowed instruction -> Halt Ok(r0)
        } else {
            (0, 100)
        };
        vecs.push(encode_sbpf_vec(&regs, due, meter, &prog, &mem));
    }

    // 7. Error & edge cases: 1,000 vectors (ExecutionOverrun, ExceededMaxInstructions,
    //    UnsupportedInstruction incl. CALL_IMM / V2 PQR / V3 JMP32 / unknown opcodes, VerifierError bad reg / CALL_REG)
    let bad_opcs: [u8; 12] = [
        0x00,
        0x06,
        ebpf::CALL_IMM,
        ebpf::HOR64_IMM,
        ebpf::LMUL64_IMM,
        ebpf::JEQ32_IMM,
        ebpf::LD_1B_REG,
        ebpf::ST_1B_IMM,
        0xfe,
        0xff,
        ebpf::CALL_REG,
        0x22,
    ];
    for i in 0..1000 {
        let (mut regs, mem) = make_rand_state(&mut rng);
        let mut prog = [0u8; 16];
        let (due, meter) = match i % 5 {
            0 => {
                // ExecutionOverrun (6)
                regs[11] = 2 + (rng.next_u64() % 10);
                (0, 100)
            }
            1 => {
                // ExceededMaxInstructions (8)
                let m = rng.next_u64() % 50;
                (m + (rng.next_u64() % 5), m)
            }
            2 => {
                // Invalid register (> 10) -> VerifierError (16)
                let pc = regs[11] as usize;
                let bad_dst = 11 + (rng.next_u64() % 5) as u8;
                prog[pc * 8..(pc + 1) * 8].copy_from_slice(&encode_insn(
                    ebpf::ADD64_REG,
                    bad_dst,
                    1,
                    0,
                    0,
                ));
                (0, 100)
            }
            3 => {
                // Invalid src register (> 10) -> VerifierError (16)
                let pc = regs[11] as usize;
                let bad_src = 11 + (rng.next_u64() % 5) as u8;
                prog[pc * 8..(pc + 1) * 8].copy_from_slice(&encode_insn(
                    ebpf::ADD64_REG,
                    1,
                    bad_src,
                    0,
                    0,
                ));
                (0, 100)
            }
            _ => {
                // Unsupported opcode -> UnsupportedInstruction (14) (or VerifierError 16 for CALL_REG)
                let pc = regs[11] as usize;
                let opc = bad_opcs[i % bad_opcs.len()];
                prog[pc * 8..(pc + 1) * 8].copy_from_slice(&encode_insn(opc, 1, 2, 0, 42));
                (0, 100)
            }
        };
        vecs.push(encode_sbpf_vec(&regs, due, meter, &prog, &mem));
    }

    assert!(vecs.len() >= 20_000, "need >= 20,000 sBPF vectors");
    vecs
}

fn encode_fee_vec(
    tx: u64,
    ed: u64,
    k1: u64,
    r1: u64,
    lps: u64,
    cu_price: u64,
    cu_limit: u32,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(FEE_INPUT_LEN);
    v.extend_from_slice(&tx.to_le_bytes());
    v.extend_from_slice(&ed.to_le_bytes());
    v.extend_from_slice(&k1.to_le_bytes());
    v.extend_from_slice(&r1.to_le_bytes());
    v.extend_from_slice(&lps.to_le_bytes());
    v.extend_from_slice(&cu_price.to_le_bytes());
    v.extend_from_slice(&cu_limit.to_le_bytes());
    v
}

fn generate_fee_vectors() -> Vec<Vec<u8>> {
    let mut rng = Rng::new(0x501a_fee2_0000_0002);
    let mut vecs = Vec::with_capacity(2_500);

    // Hand-crafted boundary / Agave unit test vectors
    let fixed: [(u64, u64, u64, u64, u64, u64, u32); 16] = [
        (0, 0, 0, 0, 5000, 0, 0),
        (1, 0, 0, 0, 5000, 0, 200_000),
        (1, 2, 3, 4, 5000, 0, 1_400_000),
        (1, 0, 0, 0, 5000, 999_999, 1),       // round up < 1.0 -> 1
        (1, 0, 0, 0, 5000, 1_000_000, 1),     // exact 1.0 -> 1
        (1, 0, 0, 0, 5000, 1_000_001, 1),     // round up > 1.0 -> 2
        (2, 0, 0, 0, 5000, 200, 100_000),     // exact 20
        (2, 0, 0, 0, 5000, 201, 100_000),     // 20.1 -> 21
        (1, 0, 0, 0, 5000, 1, 1),             // 1e-6 -> 1
        (u64::MAX, 1, 0, 0, 5000, 0, 0),      // sig sum saturate -> mul saturate
        (u64::MAX, u64::MAX, u64::MAX, u64::MAX, 1, 0, 0),
        (1, 0, 0, 0, u64::MAX, 1, 1),         // total fee saturate
        (0, 0, 0, 0, 5000, u64::MAX, 1),      // price=u64::MAX, limit=1 -> fits in u64!
        (0, 0, 0, 0, 5000, u64::MAX, 1_000_000), // exact u64::MAX
        (0, 0, 0, 0, 5000, u64::MAX, 1_000_001), // prio overflow -> saturate u64::MAX
        (0, 0, 0, 0, 5000, u64::MAX, u32::MAX),  // max u128 product -> saturate u64::MAX
    ];
    for &(tx, ed, k1, r1, lps, price, lim) in &fixed {
        vecs.push(encode_fee_vec(tx, ed, k1, r1, lps, price, lim));
    }

    // Randomized + structured edge vectors to 2,500 total
    while vecs.len() < 2_500 {
        let mode = vecs.len() % 5;
        let (tx, ed, k1, r1, lps, price, lim) = match mode {
            0 => (
                rng.next_u64() % 16,
                rng.next_u64() % 8,
                rng.next_u64() % 8,
                rng.next_u64() % 8,
                5000,
                rng.next_u64() % 10_000_000,
                (rng.next_u32() % 1_400_001),
            ),
            1 => (
                rng.next_edge_u64(),
                rng.next_edge_u64(),
                rng.next_edge_u64(),
                rng.next_edge_u64(),
                rng.next_edge_u64(),
                rng.next_edge_u64(),
                rng.next_u32(),
            ),
            2 => {
                // High price * limit crossing 2^64 boundary (u128 needed!)
                let price = (1u64 << 50) | (rng.next_u64() & ((1u64 << 50) - 1));
                let lim = 1_000 + (rng.next_u32() % 2_000_000);
                (1, 0, 0, 0, 5000, price, lim)
            }
            3 => {
                // Rounding boundaries around multiples of 1_000_000
                let base = (rng.next_u64() % 1_000_000) * 1_000_000;
                let jitter = (rng.next_u64() % 5).wrapping_sub(2);
                let price = base.wrapping_add(jitter);
                let lim = 1 + (rng.next_u32() % 100);
                (
                    rng.next_u64() % 4,
                    rng.next_u64() % 4,
                    0,
                    0,
                    5000,
                    price,
                    lim,
                )
            }
            _ => {
                // Near u64::MAX saturation
                let price = u64::MAX - (rng.next_u64() % 1_000_000);
                let lim = 999_995 + (rng.next_u32() % 15);
                (
                    rng.next_u64() % 3,
                    0,
                    0,
                    0,
                    u64::MAX / 2,
                    price,
                    lim,
                )
            }
        };
        vecs.push(encode_fee_vec(tx, ed, k1, r1, lps, price, lim));
    }
    vecs
}

fn encode_lamport_vec(pre: &[u64], post: &[u64]) -> Vec<u8> {
    assert_eq!(pre.len(), post.len());
    let mut v = Vec::with_capacity(4 + 16 * pre.len());
    v.extend_from_slice(&(pre.len() as u32).to_le_bytes());
    for &x in pre {
        v.extend_from_slice(&x.to_le_bytes());
    }
    for &x in post {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

fn generate_lamport_vectors() -> Vec<Vec<u8>> {
    let mut rng = Rng::new(0x501a_1a4b_0000_0003);
    let mut vecs = Vec::with_capacity(2_500);

    // Hand-crafted boundary vectors:
    // 0 accounts
    vecs.push(encode_lamport_vec(&[], &[]));
    // 1 account conserved & unconserved
    vecs.push(encode_lamport_vec(&[1_000_000], &[1_000_000]));
    vecs.push(encode_lamport_vec(&[1_000_000], &[1_000_001]));
    // u64 overflow conserved (2 * u64::MAX == 2 * u64::MAX)
    vecs.push(encode_lamport_vec(
        &[u64::MAX, u64::MAX],
        &[u64::MAX, u64::MAX],
    ));
    // u64 overflow trap: pre_sum mod 2^64 == post_sum mod 2^64, but pre_hi != post_hi!
    vecs.push(encode_lamport_vec(&[u64::MAX, 1], &[0, 0]));
    vecs.push(encode_lamport_vec(&[u64::MAX, u64::MAX, 2], &[0, 0, 0]));
    // Reordering + split across u64 boundary
    vecs.push(encode_lamport_vec(
        &[u64::MAX, 100, 0],
        &[u64::MAX - 50, 75, 75],
    ));
    // Max 256 accounts all u64::MAX
    vecs.push(encode_lamport_vec(&[u64::MAX; 256], &[u64::MAX; 256]));
    let mut almost = [u64::MAX; 256];
    almost[255] = u64::MAX - 1;
    vecs.push(encode_lamport_vec(&[u64::MAX; 256], &almost));

    while vecs.len() < 2_500 {
        let mode = vecs.len() % 5;
        let n = match mode {
            0 => 1 + (rng.next_u64() as usize % 8),
            1 => 2 + (rng.next_u64() as usize % 32),
            2 => 16 + (rng.next_u64() as usize % 64),
            3 => 2 + (rng.next_u64() as usize % 16),
            _ => 1 + (rng.next_u64() as usize % 256),
        };
        let mut pre = Vec::with_capacity(n);
        for _ in 0..n {
            let val = if mode == 3 {
                u64::MAX - (rng.next_u64() % 10_000)
            } else {
                rng.next_edge_u64()
            };
            pre.push(val);
        }
        let mut post = pre.clone();
        // Perform random balanced transfers
        let swaps = 1 + (rng.next_u64() as usize % (n * 2));
        for _ in 0..swaps {
            let a = (rng.next_u64() as usize) % n;
            let b = (rng.next_u64() as usize) % n;
            if a != b {
                let max_xfer = post[a].min(u64::MAX - post[b]);
                if max_xfer > 0 {
                    let amt = rng.next_u64() % (max_xfer.saturating_add(1).max(1));
                    post[a] -= amt;
                    post[b] += amt;
                }
            }
        }
        // Half conserved, half perturbed (including wraparound perturbation!)
        if vecs.len() % 2 == 1 {
            let idx = (rng.next_u64() as usize) % n;
            if vecs.len() % 6 == 1 && n >= 2 {
                // Perturb by +2^64 or -2^64 equivalent if possible, or +1/-1
                let j = (idx + 1) % n;
                if post[idx] < u64::MAX {
                    post[idx] += 1;
                } else if post[j] > 0 {
                    post[j] -= 1;
                }
            } else if post[idx] < u64::MAX {
                post[idx] += 1;
            } else {
                post[idx] -= 1;
            }
        }
        vecs.push(encode_lamport_vec(&pre, &post));
    }
    vecs
}

fn generate_single_traces(dir: &Path) {
    // 1. sBPF trace: ALU64_ADD_REG + realistic registers + memory
    let mut regs = [0u64; 12];
    regs[0] = 0x1122_3344_5566_7788;
    regs[1] = 0x0000_0004_0000_0008;
    regs[2] = 0xdead_beef_cafe_babe;
    regs[3] = 0x0000_0000_0000_1337;
    regs[11] = 0;
    let mut prog = [0u8; 16];
    // lddw r0, 0xfeedface_12345678 (exercises 2-slot LDDW decoding + pc += 2)
    prog[0..8].copy_from_slice(&encode_insn(ebpf::LD_DW_IMM, 0, 0, 0, 0x1234_5678));
    prog[8..16].copy_from_slice(&encode_insn(0, 0, 0, 0, 0xfeed_face_u32 as i32));
    let mut mem = [0u8; 64];
    for (i, b) in mem.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(3).wrapping_add(1);
    }
    let sbpf_trace = encode_sbpf_vec(&regs, 0, 100, &prog, &mem);
    fs::write(dir.join("sbpf_trace.bin"), &sbpf_trace).unwrap();

    // 2. Fee trace: 2 tx sigs + 1 ed25519 + 1 secp256k1, 5000 lps, 1_500_001 micro-lamports * 200_000 CU
    let fee_trace = encode_fee_vec(2, 1, 1, 0, 5_000, 1_500_001, 200_000);
    fs::write(dir.join("fee_trace.bin"), &fee_trace).unwrap();

    // 3. Lamport trace: 4 accounts crossing u64::MAX boundary, conserved!
    let lamport_trace = encode_lamport_vec(
        &[u64::MAX, 1_000_000_000, 500_000, 42],
        &[u64::MAX - 250_000, 1_000_250_000, 499_958, 84],
    );
    fs::write(dir.join("lamport_trace.bin"), &lamport_trace).unwrap();
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: leanify-solana-ref <gen|sbpf|fee|lamport|sbpf-one|fee-one|lamport-one> <path>");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "gen" => {
            let dir = Path::new(&args[2]);
            fs::create_dir_all(dir).expect("create out dir");
            let sbpf = generate_sbpf_vectors();
            let fee = generate_fee_vectors();
            let lamport = generate_lamport_vectors();
            write_vectors(&dir.join("sbpf_vectors.bin"), &sbpf);
            write_vectors(&dir.join("fee_vectors.bin"), &fee);
            write_vectors(&dir.join("lamport_vectors.bin"), &lamport);
            generate_single_traces(dir);
            println!(
                "generated sbpf={} fee={} lamport={} in {}",
                sbpf.len(),
                fee.len(),
                lamport.len(),
                dir.display()
            );
        }
        "sbpf" => {
            let vecs = read_vectors(&args[2]);
            let stdout = std::io::stdout();
            let mut w = BufWriter::new(stdout.lock());
            for v in &vecs {
                writeln!(w, "{}", run_sbpf_one(v)).unwrap();
            }
        }
        "fee" => {
            let vecs = read_vectors(&args[2]);
            let stdout = std::io::stdout();
            let mut w = BufWriter::new(stdout.lock());
            for v in &vecs {
                writeln!(w, "{}", run_fee_one(v)).unwrap();
            }
        }
        "lamport" => {
            let vecs = read_vectors(&args[2]);
            let stdout = std::io::stdout();
            let mut w = BufWriter::new(stdout.lock());
            for v in &vecs {
                writeln!(w, "{}", run_lamport_one(v)).unwrap();
            }
        }
        "sbpf-one" => {
            let data = fs::read(&args[2]).expect("read trace");
            println!("{}", run_sbpf_one(&data));
        }
        "fee-one" => {
            let data = fs::read(&args[2]).expect("read trace");
            println!("{}", run_fee_one(&data));
        }
        "lamport-one" => {
            let data = fs::read(&args[2]).expect("read trace");
            println!("{}", run_lamport_one(&data));
        }
        other => {
            eprintln!("unknown subcommand: {}", other);
            std::process::exit(2);
        }
    }
}
