/* sbpf_step.h: Pure sBPF Legacy (V0) single-instruction step matching solana-sbpf 0.29.0.
 *
 * Covers: ALU64, ALU32 (including legacy V0 sign-extension on ADD32/SUB32/MUL32, zero-extension
 * on NEG32/MOV32/ARSH32/etc., LE/BE), JMP64 (all 23 opcodes), LDX (B/H/W/DW), ST (B/H/W/DW),
 * STX (B/H/W/DW), LDDW, EXIT, and exact EbpfError discriminants.
 *
 * Memory model:
 *   Region 0 (RO bytecode): [0x1_0000_0000, 0x1_0000_0010) backed by prog[16]
 *   Region 1 (RW input):    [0x4_0000_0000, 0x4_0000_0040) backed by mem[64]
 */
#ifndef LEANIFY_SOLANA_SBPF_STEP_H
#define LEANIFY_SOLANA_SBPF_STEP_H

#include "solana_common.h"

#define SBPF_INPUT_LEN 192u
#define SBPF_PROG_LEN 16u
#define SBPF_PROG_INSNS 2u
#define SBPF_MEM_LEN 64u

#define SBPF_MM_BYTECODE_START 0x100000000ULL
#define SBPF_MM_STACK_LO       0x1ffffe001ULL /* MM_STACK_START - 8191 */
#define SBPF_MM_STACK_HI       0x200040fffULL /* MM_STACK_START + 65*4096 - 1 */
#define SBPF_MM_INPUT_START    0x400000000ULL

/* Step status */
#define SBPF_ST_OK   0u
#define SBPF_ST_HALT 1u
#define SBPF_ST_ERR  2u

/* EbpfError discriminants (solana-sbpf 0.29.0, src/error.rs) */
#define SBPF_ERR_NONE                 0u
#define SBPF_ERR_DIVIDE_BY_ZERO       4u
#define SBPF_ERR_EXECUTION_OVERRUN    6u
#define SBPF_ERR_EXCEEDED_MAX_INSNS   8u
#define SBPF_ERR_ACCESS_VIOLATION     11u
#define SBPF_ERR_STACK_ACCESS_VIOL    12u
#define SBPF_ERR_INVALID_INSN         13u
#define SBPF_ERR_UNSUPPORTED_INSN     14u
#define SBPF_ERR_VERIFIER             16u

typedef struct {
  uint64_t regs[12];
  uint64_t due_insn_count;
  uint64_t instruction_meter;
  uint8_t prog[SBPF_PROG_LEN];
  uint8_t mem[SBPF_MEM_LEN];
} sbpf_state_t;

typedef struct {
  uint8_t status;
  uint64_t err_code;
  uint64_t ret_val;
  uint64_t regs[12];
  uint8_t mem[SBPF_MEM_LEN];
} sbpf_result_t;

static inline uint64_t sbpf_sext32(uint32_t x) {
  return (x & 0x80000000u) ? (0xffffffff00000000ULL | (uint64_t)x) : (uint64_t)x;
}

static inline uint64_t sbpf_sext16(uint16_t x) {
  return (x & 0x8000u) ? (0xffffffffffff0000ULL | (uint64_t)x) : (uint64_t)x;
}

static inline uint32_t sbpf_arsh32(uint32_t x, uint32_t s) {
  uint32_t sh = s & 31u;
  uint32_t q = x >> sh;
  if ((x & 0x80000000u) && sh != 0u) q |= ~(0xffffffffu >> sh);
  return q;
}

static inline uint64_t sbpf_arsh64(uint64_t x, uint32_t s) {
  uint32_t sh = s & 63u;
  uint64_t q = x >> sh;
  if ((x & 0x8000000000000000ULL) && sh != 0u) q |= ~(0xffffffffffffffffULL >> sh);
  return q;
}

static inline uint16_t sbpf_bswap16(uint16_t x) {
  return (uint16_t)((x >> 8) | (x << 8));
}

static inline uint32_t sbpf_bswap32(uint32_t x) {
  return ((x & 0x000000ffu) << 24) | ((x & 0x0000ff00u) << 8) |
         ((x & 0x00ff0000u) >> 8) | ((x & 0xff000000u) >> 24);
}

static inline uint64_t sbpf_bswap64(uint64_t x) {
  uint64_t lo = (uint64_t)sbpf_bswap32((uint32_t)(x & 0xffffffffu));
  uint64_t hi = (uint64_t)sbpf_bswap32((uint32_t)(x >> 32));
  return (lo << 32) | hi;
}

static inline int sbpf_slt64(uint64_t a, uint64_t b) {
  return (a ^ 0x8000000000000000ULL) < (b ^ 0x8000000000000000ULL);
}

static inline uint64_t sbpf_mem_fault(uint64_t vm_addr) {
  if (vm_addr >= SBPF_MM_STACK_LO && vm_addr <= SBPF_MM_STACK_HI) {
    return SBPF_ERR_STACK_ACCESS_VIOL;
  }
  return SBPF_ERR_ACCESS_VIOLATION;
}

static uint64_t sbpf_mem_load(const uint8_t prog[SBPF_PROG_LEN], const uint8_t mem[SBPF_MEM_LEN],
                              uint64_t vm_addr, uint32_t w, uint64_t *val_out) {
  const uint8_t *src = NULL;
  if (vm_addr >= SBPF_MM_BYTECODE_START &&
      (vm_addr - SBPF_MM_BYTECODE_START) <= (uint64_t)(SBPF_PROG_LEN - w)) {
    src = prog + (uint32_t)(vm_addr - SBPF_MM_BYTECODE_START);
  } else if (vm_addr >= SBPF_MM_INPUT_START &&
             (vm_addr - SBPF_MM_INPUT_START) <= (uint64_t)(SBPF_MEM_LEN - w)) {
    src = mem + (uint32_t)(vm_addr - SBPF_MM_INPUT_START);
  } else {
    return sbpf_mem_fault(vm_addr);
  }
  if (w == 1u) {
    *val_out = (uint64_t)src[0];
  } else if (w == 2u) {
    *val_out = (uint64_t)sol_rd_u16_le(src);
  } else if (w == 4u) {
    *val_out = (uint64_t)sol_rd_u32_le(src);
  } else {
    *val_out = sol_rd_u64_le(src);
  }
  return SBPF_ERR_NONE;
}

static uint64_t sbpf_mem_store(uint8_t mem[SBPF_MEM_LEN], uint64_t vm_addr, uint32_t w, uint64_t val) {
  if (vm_addr >= SBPF_MM_INPUT_START &&
      (vm_addr - SBPF_MM_INPUT_START) <= (uint64_t)(SBPF_MEM_LEN - w)) {
    uint8_t *dst = mem + (uint32_t)(vm_addr - SBPF_MM_INPUT_START);
    if (w == 1u) {
      dst[0] = (uint8_t)(val & 0xffu);
    } else if (w == 2u) {
      sol_wr_u16_le(dst, (uint16_t)(val & 0xffffu));
    } else if (w == 4u) {
      sol_wr_u32_le(dst, (uint32_t)(val & 0xffffffffu));
    } else {
      sol_wr_u64_le(dst, val);
    }
    return SBPF_ERR_NONE;
  }
  return sbpf_mem_fault(vm_addr);
}

static void sbpf_decode_state(const uint8_t buf[SBPF_INPUT_LEN], sbpf_state_t *st) {
  for (uint32_t i = 0; i < 12u; i++) st->regs[i] = sol_rd_u64_le(buf + i * 8u);
  st->due_insn_count = sol_rd_u64_le(buf + 96u);
  st->instruction_meter = sol_rd_u64_le(buf + 104u);
  for (uint32_t i = 0; i < SBPF_PROG_LEN; i++) st->prog[i] = buf[112u + i];
  for (uint32_t i = 0; i < SBPF_MEM_LEN; i++) st->mem[i] = buf[128u + i];
}

static void sbpf_step(const sbpf_state_t *in, sbpf_result_t *out) {
  out->status = SBPF_ST_OK;
  out->err_code = SBPF_ERR_NONE;
  out->ret_val = 0u;
  for (uint32_t i = 0; i < 12u; i++) out->regs[i] = in->regs[i];
  for (uint32_t i = 0; i < SBPF_MEM_LEN; i++) out->mem[i] = in->mem[i];

  if (in->due_insn_count >= in->instruction_meter) {
    out->status = SBPF_ST_ERR;
    out->err_code = SBPF_ERR_EXCEEDED_MAX_INSNS;
    return;
  }
  uint64_t pc = in->regs[11];
  if (pc >= (uint64_t)SBPF_PROG_INSNS) {
    out->status = SBPF_ST_ERR;
    out->err_code = SBPF_ERR_EXECUTION_OVERRUN;
    return;
  }

  const uint8_t *ins = in->prog + (uint32_t)pc * 8u;
  uint8_t opc = ins[0];
  uint8_t dst = ins[1] & 0x0fu;
  uint8_t src = (ins[1] >> 4) & 0x0fu;
  uint16_t off_u16 = sol_rd_u16_le(ins + 2u);
  uint32_t imm32 = sol_rd_u32_le(ins + 4u);
  uint64_t off64 = sbpf_sext16(off_u16);
  uint64_t imm64 = sbpf_sext32(imm32);

  /* Verifier-enforced preconditions */
  if (dst > 10u || src > 10u) {
    out->status = SBPF_ST_ERR;
    out->err_code = SBPF_ERR_VERIFIER;
    return;
  }
  if (opc == 0x18u && pc + 1u >= (uint64_t)SBPF_PROG_INSNS) {
    out->status = SBPF_ST_ERR;
    out->err_code = SBPF_ERR_VERIFIER;
    return;
  }
  if ((opc == 0x34u || opc == 0x94u || opc == 0x37u || opc == 0x97u) && imm32 == 0u) {
    out->status = SBPF_ST_ERR;
    out->err_code = SBPF_ERR_VERIFIER;
    return;
  }
  if (opc == 0x8du) { /* CALL_REG outside single-frame slice */
    out->status = SBPF_ST_ERR;
    out->err_code = SBPF_ERR_VERIFIER;
    return;
  }

  uint64_t next_pc = pc + 1u;
  uint64_t d64 = out->regs[dst];
  uint64_t s64 = out->regs[src];
  uint32_t d32 = (uint32_t)d64;
  uint32_t s32 = (uint32_t)s64;
  uint64_t err = SBPF_ERR_NONE;
  uint64_t val = 0u;

  switch (opc) {
    /* LDDW */
    case 0x18u: {
      uint32_t hi = sol_rd_u32_le(in->prog + ((uint32_t)pc + 1u) * 8u + 4u);
      out->regs[dst] = (uint64_t)imm32 | ((uint64_t)hi << 32);
      next_pc = pc + 2u;
      break;
    }

    /* LDX (B, H, W, DW) */
    case 0x71u:
      err = sbpf_mem_load(in->prog, out->mem, s64 + off64, 1u, &val);
      if (err) { out->status = SBPF_ST_ERR; out->err_code = err; return; }
      out->regs[dst] = val;
      break;
    case 0x69u:
      err = sbpf_mem_load(in->prog, out->mem, s64 + off64, 2u, &val);
      if (err) { out->status = SBPF_ST_ERR; out->err_code = err; return; }
      out->regs[dst] = val;
      break;
    case 0x61u:
      err = sbpf_mem_load(in->prog, out->mem, s64 + off64, 4u, &val);
      if (err) { out->status = SBPF_ST_ERR; out->err_code = err; return; }
      out->regs[dst] = val;
      break;
    case 0x79u:
      err = sbpf_mem_load(in->prog, out->mem, s64 + off64, 8u, &val);
      if (err) { out->status = SBPF_ST_ERR; out->err_code = err; return; }
      out->regs[dst] = val;
      break;

    /* ST (B, H, W, DW) */
    case 0x72u:
      err = sbpf_mem_store(out->mem, d64 + off64, 1u, imm64);
      if (err) { out->status = SBPF_ST_ERR; out->err_code = err; return; }
      break;
    case 0x6au:
      err = sbpf_mem_store(out->mem, d64 + off64, 2u, imm64);
      if (err) { out->status = SBPF_ST_ERR; out->err_code = err; return; }
      break;
    case 0x62u:
      err = sbpf_mem_store(out->mem, d64 + off64, 4u, imm64);
      if (err) { out->status = SBPF_ST_ERR; out->err_code = err; return; }
      break;
    case 0x7au:
      err = sbpf_mem_store(out->mem, d64 + off64, 8u, imm64);
      if (err) { out->status = SBPF_ST_ERR; out->err_code = err; return; }
      break;

    /* STX (B, H, W, DW) */
    case 0x73u:
      err = sbpf_mem_store(out->mem, d64 + off64, 1u, s64);
      if (err) { out->status = SBPF_ST_ERR; out->err_code = err; return; }
      break;
    case 0x6bu:
      err = sbpf_mem_store(out->mem, d64 + off64, 2u, s64);
      if (err) { out->status = SBPF_ST_ERR; out->err_code = err; return; }
      break;
    case 0x63u:
      err = sbpf_mem_store(out->mem, d64 + off64, 4u, s64);
      if (err) { out->status = SBPF_ST_ERR; out->err_code = err; return; }
      break;
    case 0x7bu:
      err = sbpf_mem_store(out->mem, d64 + off64, 8u, s64);
      if (err) { out->status = SBPF_ST_ERR; out->err_code = err; return; }
      break;

    /* ALU32 (SBPF V0 legacy semantics) */
    case 0x04u: out->regs[dst] = sbpf_sext32(d32 + imm32); break;
    case 0x0cu: out->regs[dst] = sbpf_sext32(d32 + s32); break;
    case 0x14u: out->regs[dst] = sbpf_sext32(d32 - imm32); break;
    case 0x1cu: out->regs[dst] = sbpf_sext32(d32 - s32); break;
    case 0x24u: out->regs[dst] = sbpf_sext32(d32 * imm32); break;
    case 0x2cu: out->regs[dst] = sbpf_sext32(d32 * s32); break;
    case 0x34u: out->regs[dst] = (uint64_t)(d32 / imm32); break;
    case 0x3cu:
      if (s32 == 0u) { out->status = SBPF_ST_ERR; out->err_code = SBPF_ERR_DIVIDE_BY_ZERO; return; }
      out->regs[dst] = (uint64_t)(d32 / s32);
      break;
    case 0x44u: out->regs[dst] = (uint64_t)(d32 | imm32); break;
    case 0x4cu: out->regs[dst] = (uint64_t)(d32 | s32); break;
    case 0x54u: out->regs[dst] = (uint64_t)(d32 & imm32); break;
    case 0x5cu: out->regs[dst] = (uint64_t)(d32 & s32); break;
    case 0x64u: out->regs[dst] = (uint64_t)(d32 << (imm32 & 31u)); break;
    case 0x6cu: out->regs[dst] = (uint64_t)(d32 << (s32 & 31u)); break;
    case 0x74u: out->regs[dst] = (uint64_t)(d32 >> (imm32 & 31u)); break;
    case 0x7cu: out->regs[dst] = (uint64_t)(d32 >> (s32 & 31u)); break;
    case 0x84u: out->regs[dst] = (uint64_t)(0u - d32); break;
    case 0x94u: out->regs[dst] = (uint64_t)(d32 % imm32); break;
    case 0x9cu:
      if (s32 == 0u) { out->status = SBPF_ST_ERR; out->err_code = SBPF_ERR_DIVIDE_BY_ZERO; return; }
      out->regs[dst] = (uint64_t)(d32 % s32);
      break;
    case 0xa4u: out->regs[dst] = (uint64_t)(d32 ^ imm32); break;
    case 0xacu: out->regs[dst] = (uint64_t)(d32 ^ s32); break;
    case 0xb4u: out->regs[dst] = (uint64_t)imm32; break;
    case 0xbcu: out->regs[dst] = (uint64_t)s32; break;
    case 0xc4u: out->regs[dst] = (uint64_t)sbpf_arsh32(d32, imm32); break;
    case 0xccu: out->regs[dst] = (uint64_t)sbpf_arsh32(d32, s32); break;
    case 0xd4u: /* LE */
      if (imm32 == 16u) out->regs[dst] = d64 & 0xffffULL;
      else if (imm32 == 32u) out->regs[dst] = d64 & 0xffffffffULL;
      else if (imm32 == 64u) out->regs[dst] = d64;
      else { out->status = SBPF_ST_ERR; out->err_code = SBPF_ERR_INVALID_INSN; return; }
      break;
    case 0xdcu: /* BE */
      if (imm32 == 16u) out->regs[dst] = (uint64_t)sbpf_bswap16((uint16_t)(d64 & 0xffffULL));
      else if (imm32 == 32u) out->regs[dst] = (uint64_t)sbpf_bswap32((uint32_t)(d64 & 0xffffffffULL));
      else if (imm32 == 64u) out->regs[dst] = sbpf_bswap64(d64);
      else { out->status = SBPF_ST_ERR; out->err_code = SBPF_ERR_INVALID_INSN; return; }
      break;

    /* ALU64 */
    case 0x07u: out->regs[dst] = d64 + imm64; break;
    case 0x0fu: out->regs[dst] = d64 + s64; break;
    case 0x17u: out->regs[dst] = d64 - imm64; break;
    case 0x1fu: out->regs[dst] = d64 - s64; break;
    case 0x27u: out->regs[dst] = d64 * imm64; break;
    case 0x2fu: out->regs[dst] = d64 * s64; break;
    case 0x37u: out->regs[dst] = d64 / imm64; break;
    case 0x3fu:
      if (s64 == 0u) { out->status = SBPF_ST_ERR; out->err_code = SBPF_ERR_DIVIDE_BY_ZERO; return; }
      out->regs[dst] = d64 / s64;
      break;
    case 0x47u: out->regs[dst] = d64 | imm64; break;
    case 0x4fu: out->regs[dst] = d64 | s64; break;
    case 0x57u: out->regs[dst] = d64 & imm64; break;
    case 0x5fu: out->regs[dst] = d64 & s64; break;
    case 0x67u: out->regs[dst] = d64 << (imm32 & 63u); break;
    case 0x6fu: out->regs[dst] = d64 << ((uint32_t)s64 & 63u); break;
    case 0x77u: out->regs[dst] = d64 >> (imm32 & 63u); break;
    case 0x7fu: out->regs[dst] = d64 >> ((uint32_t)s64 & 63u); break;
    case 0x87u: out->regs[dst] = 0ULL - d64; break;
    case 0x97u: out->regs[dst] = d64 % imm64; break;
    case 0x9fu:
      if (s64 == 0u) { out->status = SBPF_ST_ERR; out->err_code = SBPF_ERR_DIVIDE_BY_ZERO; return; }
      out->regs[dst] = d64 % s64;
      break;
    case 0xa7u: out->regs[dst] = d64 ^ imm64; break;
    case 0xafu: out->regs[dst] = d64 ^ s64; break;
    case 0xb7u: out->regs[dst] = imm64; break;
    case 0xbfu: out->regs[dst] = s64; break;
    case 0xc7u: out->regs[dst] = sbpf_arsh64(d64, imm32); break;
    case 0xcfu: out->regs[dst] = sbpf_arsh64(d64, (uint32_t)s64); break;

    /* JMP64 */
    case 0x05u: next_pc = next_pc + off64; break;
    case 0x15u: if (d64 == imm64) next_pc = next_pc + off64; break;
    case 0x1du: if (d64 == s64) next_pc = next_pc + off64; break;
    case 0x25u: if (d64 > imm64) next_pc = next_pc + off64; break;
    case 0x2du: if (d64 > s64) next_pc = next_pc + off64; break;
    case 0x35u: if (d64 >= imm64) next_pc = next_pc + off64; break;
    case 0x3du: if (d64 >= s64) next_pc = next_pc + off64; break;
    case 0x45u: if ((d64 & imm64) != 0u) next_pc = next_pc + off64; break;
    case 0x4du: if ((d64 & s64) != 0u) next_pc = next_pc + off64; break;
    case 0x55u: if (d64 != imm64) next_pc = next_pc + off64; break;
    case 0x5du: if (d64 != s64) next_pc = next_pc + off64; break;
    case 0x65u: if (sbpf_slt64(imm64, d64)) next_pc = next_pc + off64; break;
    case 0x6du: if (sbpf_slt64(s64, d64)) next_pc = next_pc + off64; break;
    case 0x75u: if (!sbpf_slt64(d64, imm64)) next_pc = next_pc + off64; break;
    case 0x7du: if (!sbpf_slt64(d64, s64)) next_pc = next_pc + off64; break;
    case 0xa5u: if (d64 < imm64) next_pc = next_pc + off64; break;
    case 0xadu: if (d64 < s64) next_pc = next_pc + off64; break;
    case 0xb5u: if (d64 <= imm64) next_pc = next_pc + off64; break;
    case 0xbdu: if (d64 <= s64) next_pc = next_pc + off64; break;
    case 0xc5u: if (sbpf_slt64(d64, imm64)) next_pc = next_pc + off64; break;
    case 0xcdu: if (sbpf_slt64(d64, s64)) next_pc = next_pc + off64; break;
    case 0xd5u: if (!sbpf_slt64(imm64, d64)) next_pc = next_pc + off64; break;
    case 0xddu: if (!sbpf_slt64(s64, d64)) next_pc = next_pc + off64; break;

    /* EXIT (call_depth == 0) */
    case 0x95u:
      out->status = SBPF_ST_HALT;
      out->ret_val = out->regs[0];
      return;

    default:
      out->status = SBPF_ST_ERR;
      out->err_code = SBPF_ERR_UNSUPPORTED_INSN;
      return;
  }

  out->regs[11] = next_pc;
}

static void sbpf_emit_line(const uint8_t digest[32], const sbpf_result_t *res) {
  sol_puts("sbpf sha256=");
  sol_put_hex_bytes(digest, 32u);
  sol_puts(" st=");
  sol_put_u64_dec((uint64_t)res->status);
  sol_puts(" err=");
  sol_put_u64_dec(res->err_code);
  sol_puts(" ret=");
  sol_put_u64_hex(res->ret_val);
  sol_puts(" regs=");
  for (uint32_t i = 0; i < 12u; i++) sol_put_u64_hex(res->regs[i]);
  sol_puts(" mem=");
  sol_put_hex_bytes(res->mem, SBPF_MEM_LEN);
  sol_putc('\n');
}

#endif /* LEANIFY_SOLANA_SBPF_STEP_H */
