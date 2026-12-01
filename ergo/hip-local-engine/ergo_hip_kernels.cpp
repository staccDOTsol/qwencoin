// Native Windows AMD ROCm 7.2 (gfx1151 / RDNA 3.5) Fused Inference Kernels for Amazon Ergo & DSpark
// Supports:
//   - Fused BF16 Linear:  Y[M, N] = X[M, K] @ W_bf16[N, K]^T   (FP32 accumulation, no F32 weight expansion)
//   - Fused BF16 LinearT: Y[M, N] = X[M, K] @ W_bf16[K, N]     (for [K, N] tensors like gate_kernel)
//   - Fused OCP MXFP4:    Y[M, N] = X[M, K] @ dequant_mxfp4(W_u8[N, K/2], S_e8m0[N, K/32])^T
//   - Fused OCP MXFP8:    Y[M, N] = X[M, K] @ dequant_mxfp8(W_e4m3[N, K], S_e8m0[N, K/32])^T
//   - Device memory management helpers for Python ctypes (zero external dependencies)

#include <hip/hip_runtime.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

#if defined(_WIN32) && !defined(__HIP_DEVICE_COMPILE__)
#define ERGO_API extern "C" __declspec(dllexport)
#else
#define ERGO_API extern "C"
#endif

__constant__ float c_fp4_e2m1_lut[16] = {
     0.0f,  0.5f,  1.0f,  1.5f,  2.0f,  3.0f,  4.0f,  6.0f,
    -0.0f, -0.5f, -1.0f, -1.5f, -2.0f, -3.0f, -4.0f, -6.0f
};

__constant__ float c_fp8_e4m3_lut[256];
static bool g_luts_initialized = false;

static void init_fp8_lut_host() {
    if (g_luts_initialized) return;
    float host_lut[256];
    for (int b = 0; b < 256; ++b) {
        float sign = (b & 0x80) ? -1.0f : 1.0f;
        int exp = (b >> 3) & 0x0F;
        int mant = b & 0x07;
        float val = 0.0f;
        if (exp == 0) {
            val = (static_cast<float>(mant) / 8.0f) * (1.0f / 64.0f);
        } else if (exp == 15 && mant == 7) {
            val = __builtin_nanf("");
        } else {
            float p = (exp >= 7) ? static_cast<float>(1 << (exp - 7))
                                 : (1.0f / static_cast<float>(1 << (7 - exp)));
            val = (1.0f + static_cast<float>(mant) / 8.0f) * p;
        }
        host_lut[b] = sign * val;
    }
    (void)hipMemcpyToSymbol(HIP_SYMBOL(c_fp8_e4m3_lut), host_lut, sizeof(host_lut));
    g_luts_initialized = true;
}

__device__ __forceinline__ float bf16_to_f32(uint16_t bits) {
    uint32_t u = static_cast<uint32_t>(bits) << 16;
    return __uint_as_float(u);
}

__device__ __forceinline__ float e8m0_to_f32(uint8_t s) {
    if (s == 0) return 5.877471754111438e-39f; // 2^-127
    if (s == 255) return __uint_as_float(0x7FC00000u); // NaN per OCP MX spec
    return __uint_as_float(static_cast<uint32_t>(s) << 23);
}

__device__ __forceinline__ float wave32_reduce_sum(float v) {
    v += __shfl_down(v, 16, 32);
    v += __shfl_down(v, 8, 32);
    v += __shfl_down(v, 4, 32);
    v += __shfl_down(v, 2, 32);
    v += __shfl_down(v, 1, 32);
    return v;
}

// Each block has 256 threads = 8 waves of 32 lanes.
// Each wave computes 1 output row `n` across up to 8 tokens (`BM=8`) in one pass over W[n, :],
// maximizing weight reuse during prefill while keeping decode (M=1) at full memory bandwidth!
static constexpr int WAVES_PER_BLOCK = 8;
static constexpr int WAVE_SIZE = 32;
static constexpr int BLOCK_THREADS = WAVES_PER_BLOCK * WAVE_SIZE; // 256
static constexpr int BM = 8;

__global__ void k_bf16_linear_f32(
    const uint16_t* __restrict__ W, // [N, K]
    const float* __restrict__ X,    // [M, K]
    float* __restrict__ Y,          // [M, N]
    int M, int N, int K
) {
    const int wave_id = threadIdx.x >> 5;
    const int lane = threadIdx.x & 31;
    const int n = blockIdx.x * WAVES_PER_BLOCK + wave_id;
    const int m0 = blockIdx.y * BM;
    if (n >= N || m0 >= M) return;

    const int m_cnt = (m0 + BM <= M) ? BM : (M - m0);
    const uint16_t* w_row = W + static_cast<size_t>(n) * static_cast<size_t>(K);

    float acc[BM];
    #pragma unroll
    for (int j = 0; j < BM; ++j) acc[j] = 0.0f;

    // Fast path: K divisible by 64 -> vectorize 2x bf16 (uint32_t) loads per lane
    int k = lane * 2;
    for (; k + 1 < K; k += 64) {
        uint32_t pair = *reinterpret_cast<const uint32_t*>(w_row + k);
        float w0 = bf16_to_f32(static_cast<uint16_t>(pair & 0xFFFFu));
        float w1 = bf16_to_f32(static_cast<uint16_t>(pair >> 16));
        #pragma unroll
        for (int j = 0; j < BM; ++j) {
            if (j < m_cnt) {
                const float* x_row = X + static_cast<size_t>(m0 + j) * static_cast<size_t>(K);
                float2 xv = *reinterpret_cast<const float2*>(x_row + k);
                acc[j] = fmaf(w0, xv.x, acc[j]);
                acc[j] = fmaf(w1, xv.y, acc[j]);
            }
        }
    }
    // Tail if K is odd or not divisible by 2
    for (int kt = (K & ~1) + lane; kt < K; kt += 32) {
        float wv = bf16_to_f32(w_row[kt]);
        for (int j = 0; j < m_cnt; ++j) {
            acc[j] = fmaf(wv, X[static_cast<size_t>(m0 + j) * K + kt], acc[j]);
        }
    }

    #pragma unroll
    for (int j = 0; j < BM; ++j) {
        if (j < m_cnt) {
            float sum = wave32_reduce_sum(acc[j]);
            if (lane == 0) {
                Y[static_cast<size_t>(m0 + j) * static_cast<size_t>(N) + n] = sum;
            }
        }
    }
}

// Non-transposed W[K, N] BF16 linear with BM=8 token tiling: Y[m, n] = sum_k X[m, k] * W[k, n]
__global__ void k_bf16_linear_kn_f32(
    const uint16_t* __restrict__ W, // [K, N]
    const float* __restrict__ X,    // [M, K]
    float* __restrict__ Y,          // [M, N]
    int M, int N, int K
) {
    const int n = blockIdx.x * blockDim.x + threadIdx.x;
    const int m0 = blockIdx.y * BM;
    if (n >= N || m0 >= M) return;
    const int m_cnt = (m0 + BM <= M) ? BM : (M - m0);
    float acc[BM];
    #pragma unroll
    for (int j = 0; j < BM; ++j) acc[j] = 0.0f;
    for (int k = 0; k < K; ++k) {
        float wv = bf16_to_f32(W[static_cast<size_t>(k) * static_cast<size_t>(N) + n]);
        #pragma unroll
        for (int j = 0; j < BM; ++j) {
            if (j < m_cnt) {
                acc[j] = fmaf(X[static_cast<size_t>(m0 + j) * static_cast<size_t>(K) + k], wv, acc[j]);
            }
        }
    }
    #pragma unroll
    for (int j = 0; j < BM; ++j) {
        if (j < m_cnt) {
            Y[static_cast<size_t>(m0 + j) * static_cast<size_t>(N) + n] = acc[j];
        }
    }
}

// Fused OCP MXFP4 Linear:
// W_packed: [N, K/2] uint8 (lo nibble = even col, hi nibble = odd col; K must be multiple of 32)
// S_e8m0:   [N, K/32] uint8
// X:        [M, K] float32
// Y:        [M, N] float32
__global__ void k_mxfp4_linear_f32(
    const uint8_t* __restrict__ W_packed,
    const uint8_t* __restrict__ S_e8m0,
    const float* __restrict__ X,
    float* __restrict__ Y,
    int M, int N, int K,
    int hi_first // 0 = standard OCP (lo=even, hi=odd); 1 = swapped for diagnostic check
) {
    const int wave_id = threadIdx.x >> 5;
    const int lane = threadIdx.x & 31;
    const int n = blockIdx.x * WAVES_PER_BLOCK + wave_id;
    const int m0 = blockIdx.y * BM;
    if (n >= N || m0 >= M) return;

    const int m_cnt = (m0 + BM <= M) ? BM : (M - m0);
    const int num_blocks = K >> 5; // K / 32
    const uint8_t* w_row = W_packed + static_cast<size_t>(n) * static_cast<size_t>(K >> 1);
    const uint8_t* s_row = S_e8m0 + static_cast<size_t>(n) * static_cast<size_t>(num_blocks);

    float acc[BM];
    #pragma unroll
    for (int j = 0; j < BM; ++j) acc[j] = 0.0f;

    const int byte_in_blk = lane >> 1;
    const int is_odd = lane & 1;

    for (int blk = 0; blk < num_blocks; ++blk) {
        const float scale = e8m0_to_f32(s_row[blk]);
        const uint8_t b = w_row[(blk << 4) + byte_in_blk];
        const int use_hi = hi_first ? (1 - is_odd) : is_odd;
        const uint8_t nib = use_hi ? (b >> 4) : (b & 0x0Fu);
        const float wv = c_fp4_e2m1_lut[nib] * scale;
        const int k = (blk << 5) + lane;

        #pragma unroll
        for (int j = 0; j < BM; ++j) {
            if (j < m_cnt) {
                acc[j] = fmaf(wv, X[static_cast<size_t>(m0 + j) * static_cast<size_t>(K) + k], acc[j]);
            }
        }
    }

    #pragma unroll
    for (int j = 0; j < BM; ++j) {
        if (j < m_cnt) {
            float sum = wave32_reduce_sum(acc[j]);
            if (lane == 0) {
                Y[static_cast<size_t>(m0 + j) * static_cast<size_t>(N) + n] = sum;
            }
        }
    }
}

// Fused OCP MXFP8 Linear:
// W_fp8:  [N, K] uint8 (FP8 E4M3FN; K must be multiple of 32)
// S_e8m0: [N, K/32] uint8
// X:      [M, K] float32
// Y:      [M, N] float32
__global__ void k_mxfp8_linear_f32(
    const uint8_t* __restrict__ W_fp8,
    const uint8_t* __restrict__ S_e8m0,
    const float* __restrict__ X,
    float* __restrict__ Y,
    int M, int N, int K
) {
    const int wave_id = threadIdx.x >> 5;
    const int lane = threadIdx.x & 31;
    const int n = blockIdx.x * WAVES_PER_BLOCK + wave_id;
    const int m0 = blockIdx.y * BM;
    if (n >= N || m0 >= M) return;

    const int m_cnt = (m0 + BM <= M) ? BM : (M - m0);
    const int num_blocks = K >> 5;
    const uint8_t* w_row = W_fp8 + static_cast<size_t>(n) * static_cast<size_t>(K);
    const uint8_t* s_row = S_e8m0 + static_cast<size_t>(n) * static_cast<size_t>(num_blocks);

    float acc[BM];
    #pragma unroll
    for (int j = 0; j < BM; ++j) acc[j] = 0.0f;

    for (int blk = 0; blk < num_blocks; ++blk) {
        const float scale = e8m0_to_f32(s_row[blk]);
        const int k = (blk << 5) + lane;
        const uint8_t b = w_row[k];
        const float wv = c_fp8_e4m3_lut[b] * scale;

        #pragma unroll
        for (int j = 0; j < BM; ++j) {
            if (j < m_cnt) {
                acc[j] = fmaf(wv, X[static_cast<size_t>(m0 + j) * static_cast<size_t>(K) + k], acc[j]);
            }
        }
    }

    #pragma unroll
    for (int j = 0; j < BM; ++j) {
        if (j < m_cnt) {
            float sum = wave32_reduce_sum(acc[j]);
            if (lane == 0) {
                Y[static_cast<size_t>(m0 + j) * static_cast<size_t>(N) + n] = sum;
            }
        }
    }
}

ERGO_API int ergo_hip_init(char* name_buf, int name_cap, uint64_t* free_bytes, uint64_t* total_bytes) {
    int count = 0;
    hipError_t err = hipGetDeviceCount(&count);
    if (err != hipSuccess || count <= 0) return -1;
    err = hipSetDevice(0);
    if (err != hipSuccess) return -2;
    hipDeviceProp_t prop{};
    err = hipGetDeviceProperties(&prop, 0);
    if (err != hipSuccess) return -3;
    if (name_buf && name_cap > 0) {
        std::snprintf(name_buf, static_cast<size_t>(name_cap), "%s (%s)", prop.name, prop.gcnArchName);
    }
    size_t fb = 0, tb = 0;
    if (hipMemGetInfo(&fb, &tb) == hipSuccess) {
        if (free_bytes) *free_bytes = static_cast<uint64_t>(fb);
        if (total_bytes) *total_bytes = static_cast<uint64_t>(tb);
    }
    init_fp8_lut_host();
    return 0;
}

ERGO_API void* ergo_hip_malloc(size_t nbytes) {
    void* ptr = nullptr;
    if (hipMalloc(&ptr, nbytes) != hipSuccess) return nullptr;
    return ptr;
}

ERGO_API int ergo_hip_free(void* ptr) {
    if (!ptr) return 0;
    return (hipFree(ptr) == hipSuccess) ? 0 : -1;
}

ERGO_API int ergo_hip_h2d(void* dst_dev, const void* src_host, size_t nbytes) {
    return (hipMemcpy(dst_dev, src_host, nbytes, hipMemcpyHostToDevice) == hipSuccess) ? 0 : -1;
}

ERGO_API int ergo_hip_d2h(void* dst_host, const void* src_dev, size_t nbytes) {
    return (hipMemcpy(dst_host, src_dev, nbytes, hipMemcpyDeviceToHost) == hipSuccess) ? 0 : -1;
}

ERGO_API int ergo_hip_sync() {
    return (hipDeviceSynchronize() == hipSuccess) ? 0 : -1;
}

ERGO_API int ergo_hip_bf16_linear(
    const void* d_W, const void* d_X, void* d_Y, int M, int N, int K
) {
    dim3 block(BLOCK_THREADS, 1, 1);
    dim3 grid((N + WAVES_PER_BLOCK - 1) / WAVES_PER_BLOCK, (M + BM - 1) / BM, 1);
    hipLaunchKernelGGL(
        k_bf16_linear_f32, grid, block, 0, 0,
        static_cast<const uint16_t*>(d_W),
        static_cast<const float*>(d_X),
        static_cast<float*>(d_Y),
        M, N, K
    );
    return (hipGetLastError() == hipSuccess) ? 0 : -1;
}

ERGO_API int ergo_hip_bf16_linear_kn(
    const void* d_W, const void* d_X, void* d_Y, int M, int N, int K
) {
    dim3 block(256, 1, 1);
    dim3 grid((N + 255) / 256, (M + BM - 1) / BM, 1);
    hipLaunchKernelGGL(
        k_bf16_linear_kn_f32, grid, block, 0, 0,
        static_cast<const uint16_t*>(d_W),
        static_cast<const float*>(d_X),
        static_cast<float*>(d_Y),
        M, N, K
    );
    return (hipGetLastError() == hipSuccess) ? 0 : -1;
}

ERGO_API int ergo_hip_mxfp4_linear(
    const void* d_W, const void* d_S, const void* d_X, void* d_Y,
    int M, int N, int K, int hi_first
) {
    dim3 block(BLOCK_THREADS, 1, 1);
    dim3 grid((N + WAVES_PER_BLOCK - 1) / WAVES_PER_BLOCK, (M + BM - 1) / BM, 1);
    hipLaunchKernelGGL(
        k_mxfp4_linear_f32, grid, block, 0, 0,
        static_cast<const uint8_t*>(d_W),
        static_cast<const uint8_t*>(d_S),
        static_cast<const float*>(d_X),
        static_cast<float*>(d_Y),
        M, N, K, hi_first
    );
    return (hipGetLastError() == hipSuccess) ? 0 : -1;
}

ERGO_API int ergo_hip_mxfp8_linear(
    const void* d_W, const void* d_S, const void* d_X, void* d_Y,
    int M, int N, int K
) {
    init_fp8_lut_host();
    dim3 block(BLOCK_THREADS, 1, 1);
    dim3 grid((N + WAVES_PER_BLOCK - 1) / WAVES_PER_BLOCK, (M + BM - 1) / BM, 1);
    hipLaunchKernelGGL(
        k_mxfp8_linear_f32, grid, block, 0, 0,
        static_cast<const uint8_t*>(d_W),
        static_cast<const uint8_t*>(d_S),
        static_cast<const float*>(d_X),
        static_cast<float*>(d_Y),
        M, N, K
    );
    return (hipGetLastError() == hipSuccess) ? 0 : -1;
}
