// =============================================================================
// QWork/1 Direct-From-Safetensors NVIDIA CUDA Kernel
// =============================================================================
// Consumes `model-qwencoin-circuits.safetensors` directly (72 contiguous INT16
// tensors `qwork.v1.blk.{0..23}.{gate,up,down}.weight`, 64-byte aligned at
// `data_offset=23872`) with ZERO weight re-packing or lossy quantization.
//
// Targets:
//   - NVIDIA Hopper    `sm_90`  (H100 / H200)
//   - NVIDIA Blackwell `sm_100` (B200 / GB200)
//   - NVIDIA Ampere+   `sm_80`  (A100 / RTX 4090 / RTX 5090)
//
// Exactness Theorem (proven over all 264,241,152 INT16 QWork/1 weights):
//   - max(|w|)           = 2,096
//   - max(|dot|) (L1)    = 302,002  (gate: 145,404; up: 91,987; down: 302,002)
//   - INT32 headroom     = 7,110x   (302,002 << 2^31 - 1)
//   - IEEE FP32 headroom = 55.55x   (302,002 << 2^24 = 16,777,216)
//
// CRITICAL EXACTNESS INVARIANTS FOR H100 / B200:
//   1. NEVER enable TF32 (`allow_tf32=False` / `CUBLAS_PEDANTIC_MATH` /
//      `CUBLAS_COMPUTE_32F_PEDANTIC`) — TF32 has only 10 mantissa bits (exact
//      integers <= 2048 < 302,002) and breaks QWork/1 consensus!
//   2. NEVER compile with `--use_fast_math` or use FP16/BF16 Tensor Cores.
//   3. Activation sign rule is strictly `v > 0` (`0 -> -1`), with SplitMix64 +
//      xoshiro256** expansion (`qwork_expand`).
//
// Build (standalone — INT32 + IEEE FP32 tiled kernels):
//   nvcc -O3 -std=c++17 \
//     -gencode arch=compute_90,code=sm_90 \
//     -gencode arch=compute_100,code=sm_100 \
//     qwork_cuda.cu -o qwork_cuda
//
// Build (with optional cuBLAS pedantic IEEE-754 FP32 path):
//   nvcc -O3 -std=c++17 -DQWORK_USE_CUBLAS -lcublas \
//     -gencode arch=compute_90,code=sm_90 \
//     -gencode arch=compute_100,code=sm_100 \
//     qwork_cuda.cu -o qwork_cuda
//
// Run:
//   ./qwork_cuda --shard path/to/model-qwencoin-circuits.safetensors --self-test
//   ./qwork_cuda --shard path/to/model-qwencoin-circuits.safetensors --bench 2048
// =============================================================================

#include <cuda_runtime.h>
#ifdef QWORK_USE_CUBLAS
#include <cublas_v2.h>
#endif

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

// -----------------------------------------------------------------------------
// QWork/1 Constants & Tile Geometry (Hopper sm_90 / Blackwell sm_100)
// -----------------------------------------------------------------------------
static constexpr int QWORK_LAYERS = 24;
static constexpr int QWORK_N = 1024;
static constexpr int QWORK_M = 3584;
static constexpr size_t QWORK_MAT_ELEMS = static_cast<size_t>(QWORK_M) * QWORK_N; // 3,670,016
static constexpr size_t QWORK_LAYER_ELEMS = 3 * QWORK_MAT_ELEMS;                   // 11,010,048
static constexpr size_t QWORK_TOTAL_ELEMS = QWORK_LAYERS * QWORK_LAYER_ELEMS;      // 264,241,152
static constexpr size_t QWORK_TOTAL_BYTES = QWORK_TOTAL_ELEMS * sizeof(int16_t);   // 528,482,304

// 16x16 = 256 threads/block (8 warps).
// TILE_OUT = 64, TILE_B = 32, TILE_K = 64 cleanly divides N=1024 and M=3584.
// Shared memory (fused gate+up): (32*68 + 64*68*2) * 2 B = ~21.7 KB/CTA (high SM occupancy).
static constexpr int TILE_OUT = 64;
static constexpr int TILE_B = 32;
static constexpr int TILE_K = 64;
static constexpr int SMEM_STRIDE_K = TILE_K + 4; // +4 int16 padding avoids 32-bank conflicts
static constexpr int THREADS_X = 16;
static constexpr int THREADS_Y = 16;
static constexpr int REG_M = TILE_OUT / THREADS_Y; // 4 output rows/thread
static constexpr int REG_N = TILE_B / THREADS_X;   // 2 batch items/thread

#define CUDA_CHECK(expr)                                                                       \
    do {                                                                                       \
        cudaError_t _err = (expr);                                                             \
        if (_err != cudaSuccess) {                                                             \
            std::fprintf(stderr, "CUDA error %d (%s) at %s:%d in %s\n", static_cast<int>(_err),\
                         cudaGetErrorString(_err), __FILE__, __LINE__, #expr);                 \
            std::exit(1);                                                                      \
        }                                                                                      \
    } while (0)

#ifdef QWORK_USE_CUBLAS
#define CUBLAS_CHECK(expr)                                                                     \
    do {                                                                                       \
        cublasStatus_t _st = (expr);                                                           \
        if (_st != CUBLAS_STATUS_SUCCESS) {                                                    \
            std::fprintf(stderr, "cuBLAS error %d at %s:%d in %s\n", static_cast<int>(_st),    \
                         __FILE__, __LINE__, #expr);                                           \
            std::exit(1);                                                                      \
        }                                                                                      \
    } while (0)
#endif

// -----------------------------------------------------------------------------
// Device & Host Crypto / PRNG Primitives
// -----------------------------------------------------------------------------
__host__ __device__ __forceinline__ uint64_t rotl64(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

__host__ __device__ __forceinline__ uint64_t mix64(uint64_t z) {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

__host__ __device__ __forceinline__ uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

__device__ __constant__ uint32_t D_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static constexpr uint32_t H_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

__device__ __forceinline__ void sha256_32bytes_dev(const uint8_t msg[32], uint8_t out[32]) {
    uint32_t w[64];
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        w[i] = (static_cast<uint32_t>(msg[4 * i + 0]) << 24) |
               (static_cast<uint32_t>(msg[4 * i + 1]) << 16) |
               (static_cast<uint32_t>(msg[4 * i + 2]) << 8)  |
               (static_cast<uint32_t>(msg[4 * i + 3]));
    }
    w[8] = 0x80000000u;
    #pragma unroll
    for (int i = 9; i < 15; ++i) w[i] = 0u;
    w[15] = 256u;

    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = 0x6a09e667u, b = 0xbb67ae85u, c = 0x3c6ef372u, d = 0xa54ff53au;
    uint32_t e = 0x510e527fu, f = 0x9b05688cu, g = 0x1f83d9abu, h = 0x5be0cd19u;

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + D_SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    uint32_t st[8] = {
        0x6a09e667u + a, 0xbb67ae85u + b, 0x3c6ef372u + c, 0xa54ff53au + d,
        0x510e527fu + e, 0x9b05688cu + f, 0x1f83d9abu + g, 0x5be0cd19u + h
    };
    #pragma unroll
    for (int i = 0; i < 8; ++i) {
        out[4 * i + 0] = static_cast<uint8_t>(st[i] >> 24);
        out[4 * i + 1] = static_cast<uint8_t>(st[i] >> 16);
        out[4 * i + 2] = static_cast<uint8_t>(st[i] >> 8);
        out[4 * i + 3] = static_cast<uint8_t>(st[i]);
    }
}

static void sha256_host(const uint8_t* data, size_t len, uint8_t out[32]) {
    uint32_t st[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    size_t padded_len = ((len + 9 + 63) / 64) * 64;
    std::vector<uint8_t> buf(padded_len, 0);
    if (len > 0) std::memcpy(buf.data(), data, len);
    buf[len] = 0x80u;
    uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    for (int i = 0; i < 8; ++i) {
        buf[padded_len - 1 - i] = static_cast<uint8_t>((bit_len >> (8 * i)) & 0xFFu);
    }
    for (size_t off = 0; off < padded_len; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(buf[off + 4 * i + 0]) << 24) |
                   (static_cast<uint32_t>(buf[off + 4 * i + 1]) << 16) |
                   (static_cast<uint32_t>(buf[off + 4 * i + 2]) << 8)  |
                   (static_cast<uint32_t>(buf[off + 4 * i + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
        uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + H_SHA256_K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        st[0] += a; st[1] += b; st[2] += c; st[3] += d;
        st[4] += e; st[5] += f; st[6] += g; st[7] += h;
    }
    for (int i = 0; i < 8; ++i) {
        out[4 * i + 0] = static_cast<uint8_t>(st[i] >> 24);
        out[4 * i + 1] = static_cast<uint8_t>(st[i] >> 16);
        out[4 * i + 2] = static_cast<uint8_t>(st[i] >> 8);
        out[4 * i + 3] = static_cast<uint8_t>(st[i]);
    }
}

static void compute_h0_from_header80(const uint8_t hdr80[80], uint8_t h0[32], uint32_t& nonce) {
    uint8_t pre[80];
    std::memcpy(pre, hdr80, 76);
    pre[76] = pre[77] = pre[78] = pre[79] = 0;
    uint8_t mid[32];
    sha256_host(pre, 80, mid);
    sha256_host(mid, 32, h0);
    nonce = static_cast<uint32_t>(hdr80[76]) |
            (static_cast<uint32_t>(hdr80[77]) << 8) |
            (static_cast<uint32_t>(hdr80[78]) << 16) |
            (static_cast<uint32_t>(hdr80[79]) << 24);
}

// -----------------------------------------------------------------------------
// CUDA Kernel 1: SplitMix64 + xoshiro256** Seed Expansion -> x[B, 1024] in {-1,+1}
// -----------------------------------------------------------------------------
__global__ void qwork_expand_kernel(
    const uint8_t* __restrict__ h0_batch,
    const uint32_t* __restrict__ nonces,
    int32_t B,
    int32_t broadcast_h0,
    int8_t* __restrict__ x_out
) {
    int b = static_cast<int>(blockIdx.x) * static_cast<int>(blockDim.x) + static_cast<int>(threadIdx.x);
    if (b >= B) return;

    const uint8_t* h0 = h0_batch + (broadcast_h0 ? 0 : (static_cast<size_t>(b) * 32));
    uint64_t w[4];
    #pragma unroll
    for (int i = 0; i < 4; ++i) {
        uint64_t v = 0;
        #pragma unroll
        for (int k = 0; k < 8; ++k) {
            v |= static_cast<uint64_t>(h0[i * 8 + k]) << (8 * k);
        }
        w[i] = v;
    }

    uint64_t n64 = static_cast<uint64_t>(nonces[b]);
    uint64_t a = w[0] ^ ((n64 << 32) | n64);
    uint64_t s0 = mix64(a);
    uint64_t s1 = mix64(w[1] + a);
    uint64_t s2 = mix64(w[2] ^ rotl64(a, 21));
    uint64_t s3 = mix64(w[3] + rotl64(a, 42));
    if ((s0 | s1 | s2 | s3) == 0ULL) s0 = 1ULL;

    int8_t* dst = x_out + static_cast<size_t>(b) * QWORK_N;
    for (int word = 0; word < QWORK_N / 64; ++word) {
        uint64_t r = rotl64(s1 * 5ULL, 7) * 9ULL;
        uint64_t t = s1 << 17;
        s2 ^= s0;
        s3 ^= s1;
        s1 ^= s2;
        s0 ^= s3;
        s2 ^= t;
        s3 = rotl64(s3, 45);
        int base = word * 64;
        #pragma unroll 8
        for (int bit = 0; bit < 64; ++bit) {
            dst[base + bit] = ((r >> bit) & 1ULL) ? int8_t(1) : int8_t(-1);
        }
    }
}

// -----------------------------------------------------------------------------
// CUDA Kernel 2A/2B: Fused Gate+Up & Down Tiled GEMM — EXACT INT32 Accumulation
// -----------------------------------------------------------------------------
__global__ __launch_bounds__(256) void qwork_gate_up_tiled_i32_kernel(
    const int16_t* __restrict__ W_gate,
    const int16_t* __restrict__ W_up,
    const int8_t* __restrict__ X_in,
    int8_t* __restrict__ A_out,
    int32_t B
) {
    __shared__ int16_t s_g[TILE_OUT][SMEM_STRIDE_K];
    __shared__ int16_t s_u[TILE_OUT][SMEM_STRIDE_K];
    __shared__ int16_t s_x[TILE_B][SMEM_STRIDE_K];

    const int tx = static_cast<int>(threadIdx.x);
    const int ty = static_cast<int>(threadIdx.y);
    const int tid = ty * THREADS_X + tx;

    const int b_base = static_cast<int>(blockIdx.x) * TILE_B;
    const int out_base = static_cast<int>(blockIdx.y) * TILE_OUT;

    int32_t acc_g[REG_M][REG_N];
    int32_t acc_u[REG_M][REG_N];
    #pragma unroll
    for (int rm = 0; rm < REG_M; ++rm) {
        #pragma unroll
        for (int rn = 0; rn < REG_N; ++rn) {
            acc_g[rm][rn] = 0;
            acc_u[rm][rn] = 0;
        }
    }

    const int w_vec_row0 = tid >> 3;
    const int w_vec_col = (tid & 7) * 8;
    const int x_row = tid >> 3;
    const int x_col = (tid & 7) * 8;

    for (int k_base = 0; k_base < QWORK_N; k_base += TILE_K) {
        #pragma unroll
        for (int half = 0; half < 2; ++half) {
            const int r_loc = w_vec_row0 + half * 32;
            const int r_glb = out_base + r_loc;
            const size_t w_off = static_cast<size_t>(r_glb) * QWORK_N + k_base + w_vec_col;
            *reinterpret_cast<int4*>(&s_g[r_loc][w_vec_col]) =
                *reinterpret_cast<const int4*>(W_gate + w_off);
            *reinterpret_cast<int4*>(&s_u[r_loc][w_vec_col]) =
                *reinterpret_cast<const int4*>(W_up + w_off);
        }

        const int b_glb = b_base + x_row;
        if (b_glb < B) {
            const int8_t* x_ptr = X_in + static_cast<size_t>(b_glb) * QWORK_N + k_base + x_col;
            #pragma unroll
            for (int i = 0; i < 8; ++i) s_x[x_row][x_col + i] = static_cast<int16_t>(x_ptr[i]);
        } else {
            #pragma unroll
            for (int i = 0; i < 8; ++i) s_x[x_row][x_col + i] = 0;
        }

        __syncthreads();

        const int r0 = ty * REG_M;
        const int c0 = tx * REG_N;
        #pragma unroll 4
        for (int k = 0; k < TILE_K; ++k) {
            const int32_t xv0 = static_cast<int32_t>(s_x[c0 + 0][k]);
            const int32_t xv1 = static_cast<int32_t>(s_x[c0 + 1][k]);
            #pragma unroll
            for (int rm = 0; rm < REG_M; ++rm) {
                const int32_t gv = static_cast<int32_t>(s_g[r0 + rm][k]);
                const int32_t uv = static_cast<int32_t>(s_u[r0 + rm][k]);
                acc_g[rm][0] += gv * xv0;
                acc_g[rm][1] += gv * xv1;
                acc_u[rm][0] += uv * xv0;
                acc_u[rm][1] += uv * xv1;
            }
        }

        __syncthreads();
    }

    #pragma unroll
    for (int rn = 0; rn < REG_N; ++rn) {
        const int b_glb = b_base + tx * REG_N + rn;
        if (b_glb < B) {
            int8_t* dst_row = A_out + static_cast<size_t>(b_glb) * QWORK_M + out_base + ty * REG_M;
            #pragma unroll
            for (int rm = 0; rm < REG_M; ++rm) {
                dst_row[rm] = ((acc_g[rm][rn] > 0) == (acc_u[rm][rn] > 0)) ? int8_t(1) : int8_t(-1);
            }
        }
    }
}

__global__ __launch_bounds__(256) void qwork_down_tiled_i32_kernel(
    const int16_t* __restrict__ W_down,
    const int8_t* __restrict__ A_in,
    int8_t* __restrict__ X_out,
    int32_t B
) {
    __shared__ int16_t s_d[TILE_OUT][SMEM_STRIDE_K];
    __shared__ int16_t s_a[TILE_B][SMEM_STRIDE_K];

    const int tx = static_cast<int>(threadIdx.x);
    const int ty = static_cast<int>(threadIdx.y);
    const int tid = ty * THREADS_X + tx;

    const int b_base = static_cast<int>(blockIdx.x) * TILE_B;
    const int out_base = static_cast<int>(blockIdx.y) * TILE_OUT;

    int32_t acc[REG_M][REG_N];
    #pragma unroll
    for (int rm = 0; rm < REG_M; ++rm) {
        #pragma unroll
        for (int rn = 0; rn < REG_N; ++rn) {
            acc[rm][rn] = 0;
        }
    }

    const int w_vec_row0 = tid >> 3;
    const int w_vec_col = (tid & 7) * 8;
    const int a_row = tid >> 3;
    const int a_col = (tid & 7) * 8;

    for (int k_base = 0; k_base < QWORK_M; k_base += TILE_K) {
        #pragma unroll
        for (int half = 0; half < 2; ++half) {
            const int r_loc = w_vec_row0 + half * 32;
            const int r_glb = out_base + r_loc;
            const size_t w_off = static_cast<size_t>(r_glb) * QWORK_M + k_base + w_vec_col;
            *reinterpret_cast<int4*>(&s_d[r_loc][w_vec_col]) =
                *reinterpret_cast<const int4*>(W_down + w_off);
        }

        const int b_glb = b_base + a_row;
        if (b_glb < B) {
            const int8_t* a_ptr = A_in + static_cast<size_t>(b_glb) * QWORK_M + k_base + a_col;
            #pragma unroll
            for (int i = 0; i < 8; ++i) s_a[a_row][a_col + i] = static_cast<int16_t>(a_ptr[i]);
        } else {
            #pragma unroll
            for (int i = 0; i < 8; ++i) s_a[a_row][a_col + i] = 0;
        }

        __syncthreads();

        const int r0 = ty * REG_M;
        const int c0 = tx * REG_N;
        #pragma unroll 4
        for (int k = 0; k < TILE_K; ++k) {
            const int32_t av0 = static_cast<int32_t>(s_a[c0 + 0][k]);
            const int32_t av1 = static_cast<int32_t>(s_a[c0 + 1][k]);
            #pragma unroll
            for (int rm = 0; rm < REG_M; ++rm) {
                const int32_t dv = static_cast<int32_t>(s_d[r0 + rm][k]);
                acc[rm][0] += dv * av0;
                acc[rm][1] += dv * av1;
            }
        }

        __syncthreads();
    }

    #pragma unroll
    for (int rn = 0; rn < REG_N; ++rn) {
        const int b_glb = b_base + tx * REG_N + rn;
        if (b_glb < B) {
            int8_t* dst_row = X_out + static_cast<size_t>(b_glb) * QWORK_N + out_base + ty * REG_M;
            #pragma unroll
            for (int rm = 0; rm < REG_M; ++rm) {
                dst_row[rm] = (acc[rm][rn] > 0) ? int8_t(1) : int8_t(-1);
            }
        }
    }
}

// -----------------------------------------------------------------------------
// CUDA Kernel 3A/3B: Strict IEEE-754 FP32 Tiled GEMM (Zero TF32 / FP16 / BF16!)
//   Uses exact `__fmaf_rn` SIMT FP32 FMA (never TF32 Tensor Cores).
//   Provably 100% bit-exact: |partial_sum| <= 302,002 << 2^24 (55.55x headroom).
// -----------------------------------------------------------------------------
__global__ __launch_bounds__(256) void qwork_gate_up_tiled_f32_kernel(
    const int16_t* __restrict__ W_gate,
    const int16_t* __restrict__ W_up,
    const int8_t* __restrict__ X_in,
    int8_t* __restrict__ A_out,
    int32_t B
) {
    __shared__ int16_t s_g[TILE_OUT][SMEM_STRIDE_K];
    __shared__ int16_t s_u[TILE_OUT][SMEM_STRIDE_K];
    __shared__ int16_t s_x[TILE_B][SMEM_STRIDE_K];

    const int tx = static_cast<int>(threadIdx.x);
    const int ty = static_cast<int>(threadIdx.y);
    const int tid = ty * THREADS_X + tx;

    const int b_base = static_cast<int>(blockIdx.x) * TILE_B;
    const int out_base = static_cast<int>(blockIdx.y) * TILE_OUT;

    float acc_g[REG_M][REG_N];
    float acc_u[REG_M][REG_N];
    #pragma unroll
    for (int rm = 0; rm < REG_M; ++rm) {
        #pragma unroll
        for (int rn = 0; rn < REG_N; ++rn) {
            acc_g[rm][rn] = 0.0f;
            acc_u[rm][rn] = 0.0f;
        }
    }

    const int w_vec_row0 = tid >> 3;
    const int w_vec_col = (tid & 7) * 8;
    const int x_row = tid >> 3;
    const int x_col = (tid & 7) * 8;

    for (int k_base = 0; k_base < QWORK_N; k_base += TILE_K) {
        #pragma unroll
        for (int half = 0; half < 2; ++half) {
            const int r_loc = w_vec_row0 + half * 32;
            const int r_glb = out_base + r_loc;
            const size_t w_off = static_cast<size_t>(r_glb) * QWORK_N + k_base + w_vec_col;
            *reinterpret_cast<int4*>(&s_g[r_loc][w_vec_col]) =
                *reinterpret_cast<const int4*>(W_gate + w_off);
            *reinterpret_cast<int4*>(&s_u[r_loc][w_vec_col]) =
                *reinterpret_cast<const int4*>(W_up + w_off);
        }

        const int b_glb = b_base + x_row;
        if (b_glb < B) {
            const int8_t* x_ptr = X_in + static_cast<size_t>(b_glb) * QWORK_N + k_base + x_col;
            #pragma unroll
            for (int i = 0; i < 8; ++i) s_x[x_row][x_col + i] = static_cast<int16_t>(x_ptr[i]);
        } else {
            #pragma unroll
            for (int i = 0; i < 8; ++i) s_x[x_row][x_col + i] = 0;
        }

        __syncthreads();

        const int r0 = ty * REG_M;
        const int c0 = tx * REG_N;
        #pragma unroll 4
        for (int k = 0; k < TILE_K; ++k) {
            const float xv0 = static_cast<float>(s_x[c0 + 0][k]);
            const float xv1 = static_cast<float>(s_x[c0 + 1][k]);
            #pragma unroll
            for (int rm = 0; rm < REG_M; ++rm) {
                const float gv = static_cast<float>(s_g[r0 + rm][k]);
                const float uv = static_cast<float>(s_u[r0 + rm][k]);
                acc_g[rm][0] = __fmaf_rn(gv, xv0, acc_g[rm][0]);
                acc_g[rm][1] = __fmaf_rn(gv, xv1, acc_g[rm][1]);
                acc_u[rm][0] = __fmaf_rn(uv, xv0, acc_u[rm][0]);
                acc_u[rm][1] = __fmaf_rn(uv, xv1, acc_u[rm][1]);
            }
        }

        __syncthreads();
    }

    #pragma unroll
    for (int rn = 0; rn < REG_N; ++rn) {
        const int b_glb = b_base + tx * REG_N + rn;
        if (b_glb < B) {
            int8_t* dst_row = A_out + static_cast<size_t>(b_glb) * QWORK_M + out_base + ty * REG_M;
            #pragma unroll
            for (int rm = 0; rm < REG_M; ++rm) {
                dst_row[rm] = ((acc_g[rm][rn] > 0.0f) == (acc_u[rm][rn] > 0.0f)) ? int8_t(1) : int8_t(-1);
            }
        }
    }
}

__global__ __launch_bounds__(256) void qwork_down_tiled_f32_kernel(
    const int16_t* __restrict__ W_down,
    const int8_t* __restrict__ A_in,
    int8_t* __restrict__ X_out,
    int32_t B
) {
    __shared__ int16_t s_d[TILE_OUT][SMEM_STRIDE_K];
    __shared__ int16_t s_a[TILE_B][SMEM_STRIDE_K];

    const int tx = static_cast<int>(threadIdx.x);
    const int ty = static_cast<int>(threadIdx.y);
    const int tid = ty * THREADS_X + tx;

    const int b_base = static_cast<int>(blockIdx.x) * TILE_B;
    const int out_base = static_cast<int>(blockIdx.y) * TILE_OUT;

    float acc[REG_M][REG_N];
    #pragma unroll
    for (int rm = 0; rm < REG_M; ++rm) {
        #pragma unroll
        for (int rn = 0; rn < REG_N; ++rn) {
            acc[rm][rn] = 0.0f;
        }
    }

    const int w_vec_row0 = tid >> 3;
    const int w_vec_col = (tid & 7) * 8;
    const int a_row = tid >> 3;
    const int a_col = (tid & 7) * 8;

    for (int k_base = 0; k_base < QWORK_M; k_base += TILE_K) {
        #pragma unroll
        for (int half = 0; half < 2; ++half) {
            const int r_loc = w_vec_row0 + half * 32;
            const int r_glb = out_base + r_loc;
            const size_t w_off = static_cast<size_t>(r_glb) * QWORK_M + k_base + w_vec_col;
            *reinterpret_cast<int4*>(&s_d[r_loc][w_vec_col]) =
                *reinterpret_cast<const int4*>(W_down + w_off);
        }

        const int b_glb = b_base + a_row;
        if (b_glb < B) {
            const int8_t* a_ptr = A_in + static_cast<size_t>(b_glb) * QWORK_M + k_base + a_col;
            #pragma unroll
            for (int i = 0; i < 8; ++i) s_a[a_row][a_col + i] = static_cast<int16_t>(a_ptr[i]);
        } else {
            #pragma unroll
            for (int i = 0; i < 8; ++i) s_a[a_row][a_col + i] = 0;
        }

        __syncthreads();

        const int r0 = ty * REG_M;
        const int c0 = tx * REG_N;
        #pragma unroll 4
        for (int k = 0; k < TILE_K; ++k) {
            const float av0 = static_cast<float>(s_a[c0 + 0][k]);
            const float av1 = static_cast<float>(s_a[c0 + 1][k]);
            #pragma unroll
            for (int rm = 0; rm < REG_M; ++rm) {
                const float dv = static_cast<float>(s_d[r0 + rm][k]);
                acc[rm][0] = __fmaf_rn(dv, av0, acc[rm][0]);
                acc[rm][1] = __fmaf_rn(dv, av1, acc[rm][1]);
            }
        }

        __syncthreads();
    }

    #pragma unroll
    for (int rn = 0; rn < REG_N; ++rn) {
        const int b_glb = b_base + tx * REG_N + rn;
        if (b_glb < B) {
            int8_t* dst_row = X_out + static_cast<size_t>(b_glb) * QWORK_N + out_base + ty * REG_M;
            #pragma unroll
            for (int rm = 0; rm < REG_M; ++rm) {
                dst_row[rm] = (acc[rm][rn] > 0.0f) ? int8_t(1) : int8_t(-1);
            }
        }
    }
}

#ifdef QWORK_USE_CUBLAS
// Optional cuBLAS Strict-IEEE Helper Kernels (allow_tf32 = False / CUBLAS_COMPUTE_32F_PEDANTIC)
__global__ void cast_i16_to_f32_kernel(const int16_t* __restrict__ src, float* __restrict__ dst, size_t n) {
    size_t i = static_cast<size_t>(blockIdx.x) * blockDim.x + threadIdx.x;
    if (i < n) dst[i] = static_cast<float>(src[i]);
}

__global__ void cast_i8_to_f32_kernel(const int8_t* __restrict__ src, float* __restrict__ dst, size_t n) {
    size_t i = static_cast<size_t>(blockIdx.x) * blockDim.x + threadIdx.x;
    if (i < n) dst[i] = static_cast<float>(src[i]);
}

__global__ void fuse_gate_up_f32_sign_kernel(const float* __restrict__ yg, const float* __restrict__ yu,
                                             float* __restrict__ a_f32, size_t n) {
    size_t i = static_cast<size_t>(blockIdx.x) * blockDim.x + threadIdx.x;
    if (i < n) a_f32[i] = ((yg[i] > 0.0f) == (yu[i] > 0.0f)) ? 1.0f : -1.0f;
}

__global__ void down_f32_sign_kernel(const float* __restrict__ yd, float* __restrict__ x_f32,
                                     int8_t* __restrict__ x_i8, size_t n) {
    size_t i = static_cast<size_t>(blockIdx.x) * blockDim.x + threadIdx.x;
    if (i < n) {
        bool pos = (yd[i] > 0.0f);
        x_f32[i] = pos ? 1.0f : -1.0f;
        if (x_i8) x_i8[i] = pos ? int8_t(1) : int8_t(-1);
    }
}
#endif

// -----------------------------------------------------------------------------
// CUDA Kernel 4: 1024->128B LE Pack + 4-Way XOR Fold + XOR h0 + Exact SHA-256
// -----------------------------------------------------------------------------
__global__ void qwork_fold_sha256_kernel(
    const int8_t* __restrict__ x_final,
    const uint8_t* __restrict__ h0_batch,
    int32_t B,
    int32_t broadcast_h0,
    uint8_t* __restrict__ powhash_out
) {
    int b = static_cast<int>(blockIdx.x) * static_cast<int>(blockDim.x) + static_cast<int>(threadIdx.x);
    if (b >= B) return;

    const int8_t* x = x_final + static_cast<size_t>(b) * QWORK_N;
    const uint8_t* h0 = h0_batch + (broadcast_h0 ? 0 : (static_cast<size_t>(b) * 32));
    uint8_t xored[32];

    for (int i = 0; i < 32; ++i) {
        uint8_t folded = 0;
        #pragma unroll
        for (int chunk = 0; chunk < 4; ++chunk) {
            uint8_t byte_val = 0;
            const int base = (chunk * 32 + i) * 8;
            #pragma unroll
            for (int bit = 0; bit < 8; ++bit) {
                if (x[base + bit] > 0) byte_val |= static_cast<uint8_t>(1u << bit);
            }
            folded ^= byte_val;
        }
        xored[i] = folded ^ h0[i];
    }

    sha256_32bytes_dev(xored, powhash_out + static_cast<size_t>(b) * 32);
}

// -----------------------------------------------------------------------------
// Direct Safetensors Header Parser & Loader (Zero External Dependencies)
// -----------------------------------------------------------------------------
struct TensorSpan {
    uint64_t start = 0;
    uint64_t end = 0;
};

static bool parse_u64_pair(const char* s, uint64_t& a, uint64_t& b) {
    char* end1 = nullptr;
    unsigned long long v1 = std::strtoull(s, &end1, 10);
    if (end1 == s) return false;
    while (*end1 == ' ' || *end1 == '\t' || *end1 == '\n' || *end1 == '\r') ++end1;
    if (*end1 != ',') return false;
    char* end2 = nullptr;
    unsigned long long v2 = std::strtoull(end1 + 1, &end2, 10);
    if (end2 == end1 + 1) return false;
    a = static_cast<uint64_t>(v1);
    b = static_cast<uint64_t>(v2);
    return true;
}

static TensorSpan parse_tensor_entry(const std::string& hdr, const std::string& name,
                                     int expected_rows, int expected_cols) {
    std::string needle = "\"" + name + "\"";
    size_t pos = hdr.find(needle);
    if (pos == std::string::npos) throw std::runtime_error("Missing tensor: " + name);
    size_t obj_start = hdr.find('{', pos + needle.size());
    size_t obj_end = hdr.find('}', obj_start);
    if (obj_start == std::string::npos || obj_end == std::string::npos) {
        throw std::runtime_error("Malformed JSON entry: " + name);
    }
    std::string entry = hdr.substr(obj_start, obj_end - obj_start + 1);
    if (entry.find("\"I16\"") == std::string::npos) throw std::runtime_error("Tensor not I16: " + name);

    size_t sh_pos = entry.find("\"shape\"");
    size_t sh_lb = entry.find('[', sh_pos);
    size_t sh_rb = entry.find(']', sh_lb);
    uint64_t r = 0, c = 0;
    if (sh_pos == std::string::npos || sh_lb == std::string::npos || sh_rb == std::string::npos ||
        !parse_u64_pair(entry.c_str() + sh_lb + 1, r, c) ||
        r != static_cast<uint64_t>(expected_rows) || c != static_cast<uint64_t>(expected_cols)) {
        throw std::runtime_error("Unexpected shape for tensor: " + name);
    }

    size_t off_pos = entry.find("\"data_offsets\"");
    size_t off_lb = entry.find('[', off_pos);
    size_t off_rb = entry.find(']', off_lb);
    uint64_t s = 0, e = 0;
    if (off_pos == std::string::npos || off_lb == std::string::npos || off_rb == std::string::npos ||
        !parse_u64_pair(entry.c_str() + off_lb + 1, s, e)) {
        throw std::runtime_error("Malformed data_offsets for tensor: " + name);
    }
    uint64_t expected_bytes = static_cast<uint64_t>(expected_rows) * expected_cols * sizeof(int16_t);
    if (e < s || (e - s) != expected_bytes) throw std::runtime_error("Byte size mismatch: " + name);
    return TensorSpan{s, e};
}

struct QWorkDeviceWeights {
    int16_t* d_weights = nullptr;
    uint64_t data_offset = 0;
    bool all_64b_aligned = false;
    bool contiguous = false;

    void load_from_safetensors(const std::string& path) {
        std::ifstream f(path, std::ios::binary);
        if (!f) throw std::runtime_error("Failed to open safetensors shard: " + path);
        uint64_t hdr_len = 0;
        f.read(reinterpret_cast<char*>(&hdr_len), 8);
        if (!f || hdr_len == 0 || hdr_len > (64ULL << 20)) {
            throw std::runtime_error("Invalid safetensors header length");
        }
        std::string hdr(hdr_len, '\0');
        f.read(&hdr[0], static_cast<std::streamsize>(hdr_len));
        if (!f) throw std::runtime_error("Truncated safetensors header");

        data_offset = 8ULL + hdr_len;
        std::vector<TensorSpan> spans;
        spans.reserve(QWORK_LAYERS * 3);
        all_64b_aligned = true;
        contiguous = true;

        uint64_t cursor = 0;
        const char* roles[3] = {"gate", "up", "down"};
        for (int l = 0; l < QWORK_LAYERS; ++l) {
            for (int r = 0; r < 3; ++r) {
                std::string tname = "qwork.v1.blk." + std::to_string(l) + "." + roles[r] + ".weight";
                int rows = (r < 2) ? QWORK_M : QWORK_N;
                int cols = (r < 2) ? QWORK_N : QWORK_M;
                TensorSpan sp = parse_tensor_entry(hdr, tname, rows, cols);
                if (((data_offset + sp.start) % 64ULL) != 0ULL) all_64b_aligned = false;
                if (sp.start != cursor) contiguous = false;
                cursor = sp.end;
                spans.push_back(sp);
            }
        }

        std::vector<int16_t> host_w(QWORK_TOTAL_ELEMS);
        if (contiguous) {
            f.seekg(static_cast<std::streamoff>(data_offset + spans[0].start), std::ios::beg);
            f.read(reinterpret_cast<char*>(host_w.data()), static_cast<std::streamsize>(QWORK_TOTAL_BYTES));
            if (!f) throw std::runtime_error("Short read on contiguous QWork weights");
        } else {
            size_t dst_elem = 0;
            for (const auto& sp : spans) {
                f.seekg(static_cast<std::streamoff>(data_offset + sp.start), std::ios::beg);
                f.read(reinterpret_cast<char*>(host_w.data() + dst_elem),
                       static_cast<std::streamsize>(sp.end - sp.start));
                if (!f) throw std::runtime_error("Short read on QWork tensor");
                dst_elem += (sp.end - sp.start) / sizeof(int16_t);
            }
        }

        CUDA_CHECK(cudaMalloc(&d_weights, QWORK_TOTAL_BYTES));
        CUDA_CHECK(cudaMemcpy(d_weights, host_w.data(), QWORK_TOTAL_BYTES, cudaMemcpyHostToDevice));
    }

    ~QWorkDeviceWeights() {
        if (d_weights) cudaFree(d_weights);
    }
};

// -----------------------------------------------------------------------------
// Batch Evaluator (INT32, IEEE-754 FP32, and Optional Pedantic cuBLAS FP32)
// -----------------------------------------------------------------------------
enum class ExactMode { INT32, IEEE_FP32, CUBLAS_PEDANTIC_FP32 };

struct QWorkCudaRunner {
    const QWorkDeviceWeights& weights;
    int32_t max_batch = 0;
    uint8_t* d_h0 = nullptr;
    uint32_t* d_nonces = nullptr;
    int8_t* d_x = nullptr;
    int8_t* d_a = nullptr;
    uint8_t* d_out = nullptr;
#ifdef QWORK_USE_CUBLAS
    cublasHandle_t cublas = nullptr;
    float* d_w_f32_tmp = nullptr;
    float* d_x_f32 = nullptr;
    float* d_yg_f32 = nullptr;
    float* d_yu_f32 = nullptr;
    float* d_a_f32 = nullptr;
    float* d_yd_f32 = nullptr;
#endif

    QWorkCudaRunner(const QWorkDeviceWeights& w, int32_t capacity) : weights(w), max_batch(capacity) {
        CUDA_CHECK(cudaMalloc(&d_h0, static_cast<size_t>(capacity) * 32));
        CUDA_CHECK(cudaMalloc(&d_nonces, static_cast<size_t>(capacity) * sizeof(uint32_t)));
        CUDA_CHECK(cudaMalloc(&d_x, static_cast<size_t>(capacity) * QWORK_N));
        CUDA_CHECK(cudaMalloc(&d_a, static_cast<size_t>(capacity) * QWORK_M));
        CUDA_CHECK(cudaMalloc(&d_out, static_cast<size_t>(capacity) * 32));
#ifdef QWORK_USE_CUBLAS
        CUBLAS_CHECK(cublasCreate(&cublas));
        // CRITICAL: Prohibit TF32 Tensor Cores (`allow_tf32=False` equivalent)!
        CUBLAS_CHECK(cublasSetMathMode(cublas, CUBLAS_PEDANTIC_MATH));
        CUDA_CHECK(cudaMalloc(&d_w_f32_tmp, QWORK_MAT_ELEMS * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_x_f32, static_cast<size_t>(capacity) * QWORK_N * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_yg_f32, static_cast<size_t>(capacity) * QWORK_M * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_yu_f32, static_cast<size_t>(capacity) * QWORK_M * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_a_f32, static_cast<size_t>(capacity) * QWORK_M * sizeof(float)));
        CUDA_CHECK(cudaMalloc(&d_yd_f32, static_cast<size_t>(capacity) * QWORK_N * sizeof(float)));
#endif
    }

    ~QWorkCudaRunner() {
        if (d_h0) cudaFree(d_h0);
        if (d_nonces) cudaFree(d_nonces);
        if (d_x) cudaFree(d_x);
        if (d_a) cudaFree(d_a);
        if (d_out) cudaFree(d_out);
#ifdef QWORK_USE_CUBLAS
        if (cublas) cublasDestroy(cublas);
        if (d_w_f32_tmp) cudaFree(d_w_f32_tmp);
        if (d_x_f32) cudaFree(d_x_f32);
        if (d_yg_f32) cudaFree(d_yg_f32);
        if (d_yu_f32) cudaFree(d_yu_f32);
        if (d_a_f32) cudaFree(d_a_f32);
        if (d_yd_f32) cudaFree(d_yd_f32);
#endif
    }

    float eval_batch(const uint8_t* h0_batch, const uint32_t* nonces, int32_t B,
                     bool broadcast_h0, ExactMode mode, uint8_t* powhash_out) {
        if (B <= 0 || B > max_batch) throw std::runtime_error("Batch size exceeds capacity");

        CUDA_CHECK(cudaMemcpy(d_h0, h0_batch, broadcast_h0 ? 32 : static_cast<size_t>(B) * 32,
                              cudaMemcpyHostToDevice));
        CUDA_CHECK(cudaMemcpy(d_nonces, nonces, static_cast<size_t>(B) * sizeof(uint32_t),
                              cudaMemcpyHostToDevice));

        cudaEvent_t ev_start, ev_stop;
        CUDA_CHECK(cudaEventCreate(&ev_start));
        CUDA_CHECK(cudaEventCreate(&ev_stop));
        CUDA_CHECK(cudaEventRecord(ev_start));

        const dim3 grid_1d((B + 63) / 64);
        const dim3 block_1d(64);
        const dim3 block_2d(THREADS_X, THREADS_Y);
        const dim3 grid_gu((B + TILE_B - 1) / TILE_B, QWORK_M / TILE_OUT);
        const dim3 grid_dn((B + TILE_B - 1) / TILE_B, QWORK_N / TILE_OUT);

        qwork_expand_kernel<<<grid_1d, block_1d>>>(d_h0, d_nonces, B, broadcast_h0 ? 1 : 0, d_x);

        if (mode == ExactMode::INT32 || mode == ExactMode::IEEE_FP32) {
            for (int l = 0; l < QWORK_LAYERS; ++l) {
                const int16_t* w_layer = weights.d_weights + static_cast<size_t>(l) * QWORK_LAYER_ELEMS;
                const int16_t* w_gate = w_layer;
                const int16_t* w_up = w_layer + QWORK_MAT_ELEMS;
                const int16_t* w_down = w_layer + 2 * QWORK_MAT_ELEMS;
                if (mode == ExactMode::INT32) {
                    qwork_gate_up_tiled_i32_kernel<<<grid_gu, block_2d>>>(w_gate, w_up, d_x, d_a, B);
                    qwork_down_tiled_i32_kernel<<<grid_dn, block_2d>>>(w_down, d_a, d_x, B);
                } else {
                    qwork_gate_up_tiled_f32_kernel<<<grid_gu, block_2d>>>(w_gate, w_up, d_x, d_a, B);
                    qwork_down_tiled_f32_kernel<<<grid_dn, block_2d>>>(w_down, d_a, d_x, B);
                }
            }
        } else {
#ifdef QWORK_USE_CUBLAS
            const float alpha = 1.0f, beta = 0.0f;
            const size_t bx_n = static_cast<size_t>(B) * QWORK_N;
            const size_t ba_m = static_cast<size_t>(B) * QWORK_M;
            cast_i8_to_f32_kernel<<<(bx_n + 255) / 256, 256>>>(d_x, d_x_f32, bx_n);
            for (int l = 0; l < QWORK_LAYERS; ++l) {
                const int16_t* w_layer = weights.d_weights + static_cast<size_t>(l) * QWORK_LAYER_ELEMS;
                const int16_t* w_gate = w_layer;
                const int16_t* w_up = w_layer + QWORK_MAT_ELEMS;
                const int16_t* w_down = w_layer + 2 * QWORK_MAT_ELEMS;

                // Row-major Y[B, M] = X[B, N] * W[M, N]^T  <==>  Col-major Y^T[M, B] = W^T[M, N]^T * X^T[N, B]
                cast_i16_to_f32_kernel<<<(QWORK_MAT_ELEMS + 255) / 256, 256>>>(w_gate, d_w_f32_tmp, QWORK_MAT_ELEMS);
                CUBLAS_CHECK(cublasGemmEx(
                    cublas, CUBLAS_OP_T, CUBLAS_OP_N, QWORK_M, B, QWORK_N,
                    &alpha, d_w_f32_tmp, CUDA_R_32F, QWORK_N,
                    d_x_f32, CUDA_R_32F, QWORK_N, &beta, d_yg_f32, CUDA_R_32F, QWORK_M,
                    CUBLAS_COMPUTE_32F_PEDANTIC, CUBLAS_GEMM_DEFAULT));

                cast_i16_to_f32_kernel<<<(QWORK_MAT_ELEMS + 255) / 256, 256>>>(w_up, d_w_f32_tmp, QWORK_MAT_ELEMS);
                CUBLAS_CHECK(cublasGemmEx(
                    cublas, CUBLAS_OP_T, CUBLAS_OP_N, QWORK_M, B, QWORK_N,
                    &alpha, d_w_f32_tmp, CUDA_R_32F, QWORK_N,
                    d_x_f32, CUDA_R_32F, QWORK_N, &beta, d_yu_f32, CUDA_R_32F, QWORK_M,
                    CUBLAS_COMPUTE_32F_PEDANTIC, CUBLAS_GEMM_DEFAULT));

                fuse_gate_up_f32_sign_kernel<<<(ba_m + 255) / 256, 256>>>(d_yg_f32, d_yu_f32, d_a_f32, ba_m);

                cast_i16_to_f32_kernel<<<(QWORK_MAT_ELEMS + 255) / 256, 256>>>(w_down, d_w_f32_tmp, QWORK_MAT_ELEMS);
                CUBLAS_CHECK(cublasGemmEx(
                    cublas, CUBLAS_OP_T, CUBLAS_OP_N, QWORK_N, B, QWORK_M,
                    &alpha, d_w_f32_tmp, CUDA_R_32F, QWORK_M,
                    d_a_f32, CUDA_R_32F, QWORK_M, &beta, d_yd_f32, CUDA_R_32F, QWORK_N,
                    CUBLAS_COMPUTE_32F_PEDANTIC, CUBLAS_GEMM_DEFAULT));

                down_f32_sign_kernel<<<(bx_n + 255) / 256, 256>>>(
                    d_yd_f32, d_x_f32, (l == QWORK_LAYERS - 1) ? d_x : nullptr, bx_n);
            }
#else
            throw std::runtime_error("Rebuild with -DQWORK_USE_CUBLAS -lcublas to enable cuBLAS pedantic mode");
#endif
        }

        qwork_fold_sha256_kernel<<<grid_1d, block_1d>>>(d_x, d_h0, B, broadcast_h0 ? 1 : 0, d_out);

        CUDA_CHECK(cudaEventRecord(ev_stop));
        CUDA_CHECK(cudaEventSynchronize(ev_stop));
        float elapsed_ms = 0.0f;
        CUDA_CHECK(cudaEventElapsedTime(&elapsed_ms, ev_start, ev_stop));
        CUDA_CHECK(cudaEventDestroy(ev_start));
        CUDA_CHECK(cudaEventDestroy(ev_stop));

        CUDA_CHECK(cudaMemcpy(powhash_out, d_out, static_cast<size_t>(B) * 32, cudaMemcpyDeviceToHost));
        return elapsed_ms;
    }
};

// -----------------------------------------------------------------------------
// CLI Self-Test (3 Golden Vectors + 10 Deterministic Random Headers) & Benchmark
// -----------------------------------------------------------------------------
static std::string to_hex(const uint8_t* p, size_t n) {
    static const char* lut = "0123456789abcdef";
    std::string s(n * 2, '\0');
    for (size_t i = 0; i < n; ++i) {
        s[2 * i] = lut[p[i] >> 4];
        s[2 * i + 1] = lut[p[i] & 0xF];
    }
    return s;
}

static std::array<uint8_t, 80> make_random_header(int index) {
    std::array<uint8_t, 80> hdr{};
    uint64_t seed = 0x51574F524B313030ULL + static_cast<uint64_t>(index);
    for (int w = 0; w < 10; ++w) {
        seed += 0x9E3779B97F4A7C15ULL;
        uint64_t z = mix64(seed);
        for (int b = 0; b < 8; ++b) {
            hdr[w * 8 + b] = static_cast<uint8_t>((z >> (8 * b)) & 0xFFu);
        }
    }
    return hdr;
}

int main(int argc, char** argv) {
    std::string shard_path;
    bool self_test = false;
    int bench_batch = 0;
    bool dump_digests = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--shard" && i + 1 < argc) shard_path = argv[++i];
        else if (arg == "--self-test") self_test = true;
        else if (arg == "--dump-digests") dump_digests = true;
        else if (arg == "--bench" && i + 1 < argc) bench_batch = std::atoi(argv[++i]);
        else {
            std::fprintf(stderr, "Usage: %s --shard <model-qwencoin-circuits.safetensors> [--self-test] [--dump-digests] [--bench N]\n", argv[0]);
            return 2;
        }
    }
    if (shard_path.empty()) {
        std::fprintf(stderr, "Error: --shard <path> is required.\n");
        return 2;
    }
    if (!self_test && bench_batch <= 0) self_test = true;

    int dev = 0;
    cudaDeviceProp prop{};
    CUDA_CHECK(cudaGetDevice(&dev));
    CUDA_CHECK(cudaGetDeviceProperties(&prop, dev));
    std::printf("CUDA_DEVICE name=\"%s\" cc=%d.%d sm=%d warpSize=%d smem=%zu\n",
                prop.name, prop.major, prop.minor, prop.multiProcessorCount,
                prop.warpSize, prop.sharedMemPerBlock);

    QWorkDeviceWeights weights;
    weights.load_from_safetensors(shard_path);
    std::printf("SAFETENSORS data_offset=%llu contiguous=%d aligned64=%d bytes=%zu\n",
                static_cast<unsigned long long>(weights.data_offset),
                weights.contiguous ? 1 : 0, weights.all_64b_aligned ? 1 : 0, QWORK_TOTAL_BYTES);

    const std::array<uint8_t, 80> genesis_hdr = {
        1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
        168,128,224,112,190,31,67,161,171,219,0,54,219,41,228,197,141,227,232,100,
        108,151,137,10,184,130,25,156,249,155,220,35,96,73,245,106,255,255,0,32,6,0,0,0
    };
    std::array<uint8_t, 80> v2_hdr{};
    v2_hdr[0] = 1;
    v2_hdr[4] = 0xa1; v2_hdr[5] = 0xb2; v2_hdr[6] = 0xc3; v2_hdr[7] = 0xd4;
    v2_hdr[76] = 0xa1; v2_hdr[77] = 0xb2; v2_hdr[78] = 0xc3; v2_hdr[79] = 0xd4;

    std::array<uint8_t, 80> v3_hdr{};
    v3_hdr[0] = 1;
    v3_hdr[4] = 0xde; v3_hdr[5] = 0xad; v3_hdr[6] = 0xbe; v3_hdr[7] = 0xef;
    v3_hdr[76] = 0xde; v3_hdr[77] = 0xad; v3_hdr[78] = 0xbe; v3_hdr[79] = 0xef;

    if (self_test) {
        struct NamedCase {
            std::string name;
            std::array<uint8_t, 80> hdr;
            std::string expected;
        };
        std::vector<NamedCase> cases = {
            {"genesis", genesis_hdr, "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"},
            {"receipt_a1b2c3d4", v2_hdr, "7406475c90fd190c578701c159facea585025a368f52484498bd6b9c74f61a88"},
            {"receipt_deadbeef", v3_hdr, "9d70d9327209c3c30a464ced25395c1c57169eb2a643bfc39dd75eae1bc0a9ce"},
        };
        for (int i = 0; i < 10; ++i) {
            cases.push_back({"random_" + std::to_string(i), make_random_header(i), ""});
        }

        const int B = static_cast<int>(cases.size());
        std::vector<uint8_t> h0_batch(B * 32);
        std::vector<uint32_t> nonces(B);
        for (int i = 0; i < B; ++i) compute_h0_from_header80(cases[i].hdr.data(), &h0_batch[i * 32], nonces[i]);

        QWorkCudaRunner runner(weights, B);
        std::vector<uint8_t> out_i32(B * 32), out_f32(B * 32);
        float ms_i32 = runner.eval_batch(h0_batch.data(), nonces.data(), B, false, ExactMode::INT32, out_i32.data());
        float ms_f32 = runner.eval_batch(h0_batch.data(), nonces.data(), B, false, ExactMode::IEEE_FP32, out_f32.data());

#ifdef QWORK_USE_CUBLAS
        std::vector<uint8_t> out_cublas(B * 32);
        float ms_cublas = runner.eval_batch(h0_batch.data(), nonces.data(), B, false, ExactMode::CUBLAS_PEDANTIC_FP32, out_cublas.data());
#endif

        int failures = 0;
        for (int i = 0; i < B; ++i) {
            std::string hex_i32 = to_hex(&out_i32[i * 32], 32);
            std::string hex_f32 = to_hex(&out_f32[i * 32], 32);
            bool ok = (hex_i32 == hex_f32) && (cases[i].expected.empty() || hex_i32 == cases[i].expected);
#ifdef QWORK_USE_CUBLAS
            ok = ok && (hex_i32 == to_hex(&out_cublas[i * 32], 32));
#endif
            if (!ok) {
                ++failures;
                std::fprintf(stderr, "FAIL %-16s i32=%s f32=%s expected=%s\n",
                             cases[i].name.c_str(), hex_i32.c_str(), hex_f32.c_str(), cases[i].expected.c_str());
            } else if (dump_digests || !cases[i].expected.empty()) {
                std::printf("PASS %-16s %s\n", cases[i].name.c_str(), hex_i32.c_str());
            }
        }
#ifdef QWORK_USE_CUBLAS
        std::printf("CUDA_SELF_TEST cases=%d failures=%d i32_ms=%.2f f32_ms=%.2f cublas_pedantic_ms=%.2f\n",
                    B, failures, ms_i32, ms_f32, ms_cublas);
#else
        std::printf("CUDA_SELF_TEST cases=%d failures=%d i32_ms=%.2f f32_ms=%.2f\n",
                    B, failures, ms_i32, ms_f32);
#endif
        if (failures > 0) return 1;
    }

    if (bench_batch > 0) {
        uint8_t h0[32];
        uint32_t base_nonce = 0;
        compute_h0_from_header80(genesis_hdr.data(), h0, base_nonce);
        std::vector<uint32_t> nonces(bench_batch);
        for (int i = 0; i < bench_batch; ++i) nonces[i] = base_nonce + static_cast<uint32_t>(i);
        std::vector<uint8_t> out_i32(static_cast<size_t>(bench_batch) * 32);
        std::vector<uint8_t> out_f32(static_cast<size_t>(bench_batch) * 32);

        QWorkCudaRunner runner(weights, bench_batch);
        runner.eval_batch(h0, nonces.data(), bench_batch, true, ExactMode::INT32, out_i32.data());
        float ms_i32 = runner.eval_batch(h0, nonces.data(), bench_batch, true, ExactMode::INT32, out_i32.data());
        runner.eval_batch(h0, nonces.data(), bench_batch, true, ExactMode::IEEE_FP32, out_f32.data());
        float ms_f32 = runner.eval_batch(h0, nonces.data(), bench_batch, true, ExactMode::IEEE_FP32, out_f32.data());

        if (out_i32 != out_f32) {
            std::fprintf(stderr, "ERROR: INT32 vs IEEE_FP32 mismatch in benchmark!\n");
            return 1;
        }
        std::printf("CUDA_BENCH batch=%d i32_ms=%.2f (%.1f H/s) f32_ms=%.2f (%.1f H/s) bit_exact_match=1\n",
                    bench_batch, ms_i32, (bench_batch * 1000.0) / ms_i32,
                    ms_f32, (bench_batch * 1000.0) / ms_f32);
    }
    return 0;
}
