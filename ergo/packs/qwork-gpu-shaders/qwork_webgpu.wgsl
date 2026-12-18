// =============================================================================
// QWork/1 Direct-From-Safetensors WebGPU Compute Shader (WGSL 1.0)
// =============================================================================
// Consumes `model-qwencoin-circuits.safetensors` INT16 matrices DIRECTLY as
// little-endian `array<u32>` storage buffers (two signed INT16 weights packed
// per `u32`, unpacked via WGSL `extractBits` with exact `i32` accumulation).
//
// Design guarantees for ALL browsers (Chrome Dawn, Firefox wgpu/naga, Safari):
//   - Zero `u64` / `i16` shader extensions required (pure WGSL 1.0 core).
//   - Workgroup shared memory = 12,288 bytes (12 KiB <= 16 KiB WebGPU minimum).
//   - Per-matrix buffer size = 7,340,032 bytes (7.0 MiB << 128 MiB WebGPU
//     default `maxStorageBufferBindingSize`), or upload 4x128 MiB slabs with
//     `params.weight_u32_offset` pointing directly into safetensors bytes!
//   - Exact 64-bit SplitMix64 + xoshiro256** implemented via `U64{lo, hi}`.
//   - Exact `i32` tiled GEMM (max |dot| = 302,002 << 2^31 - 1, 7,110x headroom).
//   - Strict `v > 0i` sign activation (`0 -> -1`).
//   - Complete on-GPU 1024->128B LE pack + 4-way XOR fold + XOR h0 + SHA-256!
//
// Dispatch pipeline per batch of B nonces:
//   1. `qwork_expand`:        dispatchWorkgroups(ceil(B / 64), 1, 1)
//   2. For layer = 0..23:
//      a. Bind `qwork.v1.blk.{layer}.gate.weight` -> binding(3),
//         `qwork.v1.blk.{layer}.up.weight`        -> binding(4).
//         `qwork_gate_up_tiled`: dispatchWorkgroups(ceil(B / 16), 3584 / 16, 1)
//      b. Bind `qwork.v1.blk.{layer}.down.weight` -> binding(3).
//         `qwork_down_tiled`:    dispatchWorkgroups(ceil(B / 16), 1024 / 16, 1)
//   3. `qwork_fold_sha256`:   dispatchWorkgroups(ceil(B / 64), 1, 1)
//      Read `out_digest` as `Uint8Array(B * 32)` directly (canonical byte order).
// =============================================================================

const QWORK_N: u32 = 1024u;
const QWORK_M: u32 = 3584u;
const QWORK_N_U32: u32 = 512u;   // 1024 INT16s = 512 packed u32 words per row
const QWORK_M_U32: u32 = 1792u;  // 3584 INT16s = 1792 packed u32 words per row
const TILE_B: u32 = 16u;
const TILE_OUT: u32 = 16u;
const TILE_K: u32 = 64u;
const TILE_K_U32: u32 = 32u;     // 64 INT16s = 32 packed u32 words

struct Params {
    batch_size: u32,
    broadcast_h0: u32,       // 1 = single shared h0[0..7] for mining batch; 0 = per-item h0[b*8..b*8+7]
    w0_u32_offset: u32,      // u32 word offset into `w_primary` (0 when binding per-matrix slice)
    w1_u32_offset: u32,      // u32 word offset into `w_secondary` (0 when binding per-matrix slice)
};

@group(0) @binding(0) var<uniform> params: Params;
@group(0) @binding(1) var<storage, read> h0_words: array<u32>;
@group(0) @binding(2) var<storage, read> nonces: array<u32>;
@group(0) @binding(3) var<storage, read> w_primary: array<u32>;
@group(0) @binding(4) var<storage, read> w_secondary: array<u32>;
@group(0) @binding(5) var<storage, read_write> x_buf: array<i32>;
@group(0) @binding(6) var<storage, read_write> a_buf: array<i32>;
@group(0) @binding(7) var<storage, read_write> out_digest: array<u32>;

// Shared workgroup tiles: 3 * (16 * 64 * 4 B) = 12,288 B <= 16 KiB default WebGPU limit
var<workgroup> s_w0: array<array<i32, 64>, 16>;
var<workgroup> s_w1: array<array<i32, 64>, 16>;
var<workgroup> s_act: array<array<i32, 64>, 16>;

// -----------------------------------------------------------------------------
// Signed INT16 Pair Unpacking from Little-Endian u32 (Direct Safetensors Bytes)
// -----------------------------------------------------------------------------
fn unpack_i16_lo(packed: u32) -> i32 {
    return extractBits(bitcast<i32>(packed), 0u, 16u);
}

fn unpack_i16_hi(packed: u32) -> i32 {
    return extractBits(bitcast<i32>(packed), 16u, 16u);
}

// -----------------------------------------------------------------------------
// Exact 64-Bit Unsigned Arithmetic Emulation via (lo: u32, hi: u32)
// -----------------------------------------------------------------------------
struct U64 {
    lo: u32,
    hi: u32,
};

fn u64_add(a: U64, b: U64) -> U64 {
    let lo = a.lo + b.lo;
    let carry = select(0u, 1u, lo < a.lo);
    return U64(lo, a.hi + b.hi + carry);
}

fn u64_xor(a: U64, b: U64) -> U64 {
    return U64(a.lo ^ b.lo, a.hi ^ b.hi);
}

fn u64_shl(a: U64, k: u32) -> U64 {
    if (k == 0u) {
        return a;
    } else if (k < 32u) {
        return U64(a.lo << k, (a.hi << k) | (a.lo >> (32u - k)));
    } else if (k == 32u) {
        return U64(0u, a.lo);
    } else {
        return U64(0u, a.lo << (k - 32u));
    }
}

fn u64_shr(a: U64, k: u32) -> U64 {
    if (k == 0u) {
        return a;
    } else if (k < 32u) {
        return U64((a.lo >> k) | (a.hi << (32u - k)), a.hi >> k);
    } else if (k == 32u) {
        return U64(a.hi, 0u);
    } else {
        return U64(a.hi >> (k - 32u), 0u);
    }
}

fn u64_rotl(a: U64, k: u32) -> U64 {
    if (k == 0u) {
        return a;
    } else if (k < 32u) {
        let rk = 32u - k;
        return U64((a.lo << k) | (a.hi >> rk), (a.hi << k) | (a.lo >> rk));
    } else if (k == 32u) {
        return U64(a.hi, a.lo);
    } else {
        let lk = k - 32u;
        let rk = 64u - k;
        return U64((a.hi << lk) | (a.lo >> rk), (a.lo << lk) | (a.hi >> rk));
    }
}

fn u64_mul(a: U64, b: U64) -> U64 {
    let a0 = a.lo & 0xFFFFu;
    let a1 = a.lo >> 16u;
    let b0 = b.lo & 0xFFFFu;
    let b1 = b.lo >> 16u;

    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;

    let mid = (p00 >> 16u) + (p01 & 0xFFFFu) + (p10 & 0xFFFFu);
    let lo = (p00 & 0xFFFFu) | ((mid & 0xFFFFu) << 16u);
    let carry_hi = p11 + (p01 >> 16u) + (p10 >> 16u) + (mid >> 16u);
    let hi = carry_hi + a.lo * b.hi + a.hi * b.lo;
    return U64(lo, hi);
}

fn mix64(z_in: U64) -> U64 {
    var z = u64_mul(u64_xor(z_in, u64_shr(z_in, 30u)), U64(0x1CE4E5B9u, 0xBF58476Du));
    z = u64_mul(u64_xor(z, u64_shr(z, 27u)), U64(0x133111EBu, 0x94D049BBu));
    return u64_xor(z, u64_shr(z, 31u));
}

// -----------------------------------------------------------------------------
// Entry Point 1: SplitMix64 + xoshiro256** Expansion -> x_buf[B, 1024] in {-1,+1}
// -----------------------------------------------------------------------------
@compute @workgroup_size(64, 1, 1)
fn qwork_expand(@builtin(global_invocation_id) gid: vec3<u32>) {
    let b = gid.x;
    if (b >= params.batch_size) {
        return;
    }

    let h0_base = select(b * 8u, 0u, params.broadcast_h0 != 0u);
    let w0 = U64(h0_words[h0_base + 0u], h0_words[h0_base + 1u]);
    let w1 = U64(h0_words[h0_base + 2u], h0_words[h0_base + 3u]);
    let w2 = U64(h0_words[h0_base + 4u], h0_words[h0_base + 5u]);
    let w3 = U64(h0_words[h0_base + 6u], h0_words[h0_base + 7u]);

    let n32 = nonces[b];
    let a = u64_xor(w0, U64(n32, n32));
    var s0 = mix64(a);
    var s1 = mix64(u64_add(w1, a));
    var s2 = mix64(u64_xor(w2, u64_rotl(a, 21u)));
    var s3 = mix64(u64_add(w3, u64_rotl(a, 42u)));
    if ((s0.lo | s0.hi | s1.lo | s1.hi | s2.lo | s2.hi | s3.lo | s3.hi) == 0u) {
        s0 = U64(1u, 0u);
    }

    let x_base = b * QWORK_N;
    for (var word: u32 = 0u; word < 16u; word = word + 1u) {
        let r = u64_mul(u64_rotl(u64_mul(s1, U64(5u, 0u)), 7u), U64(9u, 0u));
        let t = u64_shl(s1, 17u);
        s2 = u64_xor(s2, s0);
        s3 = u64_xor(s3, s1);
        s1 = u64_xor(s1, s2);
        s0 = u64_xor(s0, s3);
        s2 = u64_xor(s2, t);
        s3 = u64_rotl(s3, 45u);

        let dst = x_base + word * 64u;
        for (var bit: u32 = 0u; bit < 32u; bit = bit + 1u) {
            x_buf[dst + bit] = select(-1i, 1i, ((r.lo >> bit) & 1u) != 0u);
            x_buf[dst + 32u + bit] = select(-1i, 1i, ((r.hi >> bit) & 1u) != 0u);
        }
    }
}

// -----------------------------------------------------------------------------
// Entry Point 2: Fused Gate+Up Tiled Exact i32 GEMM
//   Reads packed INT16 pairs from `w_primary` (gate) and `w_secondary` (up).
//   a_buf[b, row] = ((acc_g > 0) == (acc_u > 0)) ? +1 : -1
// -----------------------------------------------------------------------------
@compute @workgroup_size(16, 16, 1)
fn qwork_gate_up_tiled(
    @builtin(workgroup_id) wg_id: vec3<u32>,
    @builtin(local_invocation_id) lid: vec3<u32>
) {
    let tx = lid.x; // 0..15 (batch)
    let ty = lid.y; // 0..15 (output row)
    let tid = ty * 16u + tx;

    let b_base = wg_id.x * TILE_B;
    let out_base = wg_id.y * TILE_OUT;
    let b_glb = b_base + tx;
    let out_glb = out_base + ty;

    var acc_g: i32 = 0i;
    var acc_u: i32 = 0i;

    let load_row = tid >> 4u;             // 0..15
    let load_pair = tid & 15u;            // 0..15 -> 2 u32 words (4 INT16s) per thread
    let act_col_base = load_pair * 4u;    // 0, 4, ..., 60

    for (var k_base: u32 = 0u; k_base < QWORK_N; k_base = k_base + TILE_K) {
        let w_row_glb = out_base + load_row;
        let k_u32_base = k_base >> 1u;

        // Unpack 4 INT16 gate weights and 4 INT16 up weights per thread
        if (w_row_glb < QWORK_M) {
            for (var p: u32 = 0u; p < 2u; p = p + 1u) {
                let col_u32 = load_pair * 2u + p;
                let row_off = w_row_glb * QWORK_N_U32 + k_u32_base + col_u32;
                let pg = w_primary[params.w0_u32_offset + row_off];
                let pu = w_secondary[params.w1_u32_offset + row_off];
                let k_loc = col_u32 * 2u;
                s_w0[load_row][k_loc + 0u] = unpack_i16_lo(pg);
                s_w0[load_row][k_loc + 1u] = unpack_i16_hi(pg);
                s_w1[load_row][k_loc + 0u] = unpack_i16_lo(pu);
                s_w1[load_row][k_loc + 1u] = unpack_i16_hi(pu);
            }
        } else {
            for (var c: u32 = 0u; c < 4u; c = c + 1u) {
                s_w0[load_row][act_col_base + c] = 0i;
                s_w1[load_row][act_col_base + c] = 0i;
            }
        }

        let b_load = b_base + load_row;
        if (b_load < params.batch_size) {
            let x_off = b_load * QWORK_N + k_base + act_col_base;
            s_act[load_row][act_col_base + 0u] = x_buf[x_off + 0u];
            s_act[load_row][act_col_base + 1u] = x_buf[x_off + 1u];
            s_act[load_row][act_col_base + 2u] = x_buf[x_off + 2u];
            s_act[load_row][act_col_base + 3u] = x_buf[x_off + 3u];
        } else {
            s_act[load_row][act_col_base + 0u] = 0i;
            s_act[load_row][act_col_base + 1u] = 0i;
            s_act[load_row][act_col_base + 2u] = 0i;
            s_act[load_row][act_col_base + 3u] = 0i;
        }

        workgroupBarrier();

        for (var k: u32 = 0u; k < TILE_K; k = k + 1u) {
            let xv = s_act[tx][k];
            acc_g = acc_g + s_w0[ty][k] * xv;
            acc_u = acc_u + s_w1[ty][k] * xv;
        }

        workgroupBarrier();
    }

    if (b_glb < params.batch_size && out_glb < QWORK_M) {
        let sg = acc_g > 0i;
        let su = acc_u > 0i;
        a_buf[b_glb * QWORK_M + out_glb] = select(-1i, 1i, sg == su);
    }
}

// -----------------------------------------------------------------------------
// Entry Point 3: Down-Projection Tiled Exact i32 GEMM
//   Reads packed INT16 pairs from `w_primary` (down).
//   x_buf[b, row] = (acc_d > 0) ? +1 : -1
// -----------------------------------------------------------------------------
@compute @workgroup_size(16, 16, 1)
fn qwork_down_tiled(
    @builtin(workgroup_id) wg_id: vec3<u32>,
    @builtin(local_invocation_id) lid: vec3<u32>
) {
    let tx = lid.x;
    let ty = lid.y;
    let tid = ty * 16u + tx;

    let b_base = wg_id.x * TILE_B;
    let out_base = wg_id.y * TILE_OUT;
    let b_glb = b_base + tx;
    let out_glb = out_base + ty;

    var acc_d: i32 = 0i;

    let load_row = tid >> 4u;
    let load_pair = tid & 15u;
    let act_col_base = load_pair * 4u;

    for (var k_base: u32 = 0u; k_base < QWORK_M; k_base = k_base + TILE_K) {
        let w_row_glb = out_base + load_row;
        let k_u32_base = k_base >> 1u;

        if (w_row_glb < QWORK_N) {
            for (var p: u32 = 0u; p < 2u; p = p + 1u) {
                let col_u32 = load_pair * 2u + p;
                let pd = w_primary[params.w0_u32_offset + w_row_glb * QWORK_M_U32 + k_u32_base + col_u32];
                let k_loc = col_u32 * 2u;
                s_w0[load_row][k_loc + 0u] = unpack_i16_lo(pd);
                s_w0[load_row][k_loc + 1u] = unpack_i16_hi(pd);
            }
        } else {
            for (var c: u32 = 0u; c < 4u; c = c + 1u) {
                s_w0[load_row][act_col_base + c] = 0i;
            }
        }

        let b_load = b_base + load_row;
        if (b_load < params.batch_size) {
            let a_off = b_load * QWORK_M + k_base + act_col_base;
            s_act[load_row][act_col_base + 0u] = a_buf[a_off + 0u];
            s_act[load_row][act_col_base + 1u] = a_buf[a_off + 1u];
            s_act[load_row][act_col_base + 2u] = a_buf[a_off + 2u];
            s_act[load_row][act_col_base + 3u] = a_buf[a_off + 3u];
        } else {
            s_act[load_row][act_col_base + 0u] = 0i;
            s_act[load_row][act_col_base + 1u] = 0i;
            s_act[load_row][act_col_base + 2u] = 0i;
            s_act[load_row][act_col_base + 3u] = 0i;
        }

        workgroupBarrier();

        for (var k: u32 = 0u; k < TILE_K; k = k + 1u) {
            acc_d = acc_d + s_w0[ty][k] * s_act[tx][k];
        }

        workgroupBarrier();
    }

    if (b_glb < params.batch_size && out_glb < QWORK_N) {
        x_buf[b_glb * QWORK_N + out_glb] = select(-1i, 1i, acc_d > 0i);
    }
}

// -----------------------------------------------------------------------------
// Entry Point 4: 1024-Bit Pack + 4-Way XOR Fold + XOR h0 + Exact FIPS SHA-256
// -----------------------------------------------------------------------------
var<private> SHA256_K: array<u32, 64> = array<u32, 64>(
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
);

fn rotr32(x: u32, n: u32) -> u32 {
    return (x >> n) | (x << (32u - n));
}

fn bswap32(x: u32) -> u32 {
    return ((x & 0x000000FFu) << 24u) |
           ((x & 0x0000FF00u) << 8u)  |
           ((x & 0x00FF0000u) >> 8u)  |
           ((x & 0xFF000000u) >> 24u);
}

fn pack32_le(base: u32) -> u32 {
    var acc: u32 = 0u;
    for (var bit: u32 = 0u; bit < 32u; bit = bit + 1u) {
        if (x_buf[base + bit] > 0i) {
            acc = acc | (1u << bit);
        }
    }
    return acc;
}

@compute @workgroup_size(64, 1, 1)
fn qwork_fold_sha256(@builtin(global_invocation_id) gid: vec3<u32>) {
    let b = gid.x;
    if (b >= params.batch_size) {
        return;
    }

    let x_base = b * QWORK_N;
    let h0_base = select(b * 8u, 0u, params.broadcast_h0 != 0u);

    var w: array<u32, 64>;
    for (var i: u32 = 0u; i < 8u; i = i + 1u) {
        let f = pack32_le(x_base + i * 32u) ^
                pack32_le(x_base + 256u + i * 32u) ^
                pack32_le(x_base + 512u + i * 32u) ^
                pack32_le(x_base + 768u + i * 32u);
        // XOR little-endian folded word with little-endian h0 word, then convert to big-endian SHA-256 word
        w[i] = bswap32(f ^ h0_words[h0_base + i]);
    }
    w[8] = 0x80000000u;
    for (var i: u32 = 9u; i < 15u; i = i + 1u) {
        w[i] = 0u;
    }
    w[15] = 256u; // 32-byte message length in bits

    for (var i: u32 = 16u; i < 64u; i = i + 1u) {
        let s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        let s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    var a = 0x6a09e667u;
    var bv = 0xbb67ae85u;
    var c = 0x3c6ef372u;
    var d = 0xa54ff53au;
    var e = 0x510e527fu;
    var f = 0x9b05688cu;
    var g = 0x1f83d9abu;
    var h = 0x5be0cd19u;

    for (var i: u32 = 0u; i < 64u; i = i + 1u) {
        let S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        let ch = (e & f) ^ ((~e) & g);
        let t1 = h + S1 + ch + SHA256_K[i] + w[i];
        let S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        let maj = (a & bv) ^ (a & c) ^ (bv & c);
        let t2 = S0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = bv;
        bv = a;
        a = t1 + t2;
    }

    // Store byte-swapped so `new Uint8Array(outBuffer)` reads canonical 32-byte digest directly
    let out_base = b * 8u;
    out_digest[out_base + 0u] = bswap32(0x6a09e667u + a);
    out_digest[out_base + 1u] = bswap32(0xbb67ae85u + bv);
    out_digest[out_base + 2u] = bswap32(0x3c6ef372u + c);
    out_digest[out_base + 3u] = bswap32(0xa54ff53au + d);
    out_digest[out_base + 4u] = bswap32(0x510e527fu + e);
    out_digest[out_base + 5u] = bswap32(0x9b05688cu + f);
    out_digest[out_base + 6u] = bswap32(0x1f83d9abu + g);
    out_digest[out_base + 7u] = bswap32(0x5be0cd19u + h);
}
