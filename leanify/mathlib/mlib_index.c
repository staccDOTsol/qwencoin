/* mlib_index.c: streaming format-3.1.0 NDJSON indexer, firmware SHA-256 hasher,
 * LKP1 pin-digest engine, and Pin-Merkle tree builder for Mathlib warranted replay.
 *
 * Usage:
 *   mlib_index EXPORT.ndjson OUT_DIR
 *
 * Writes into OUT_DIR:
 *   meta.json          - the export's {"meta":...} line
 *   name_offs.bin      - uint64_t file offsets for name indices 0..n_names-1
 *   level_offs.bin     - uint64_t file offsets for level indices 0..n_levels-1
 *   expr_offs.bin      - uint64_t file offsets for expr indices 0..n_exprs-1
 *   decl_offs.bin      - uint64_t file offsets for decl records 0..n_decls-1
 *   decls.tsv          - tab-separated: leaf_idx, decl_idx, kind, primary_name, pin_hex, all_names_csv, deps_csv
 *   merkle_tree.bin    - binary Pin-Merkle tree ("MKT1", n_leaves, n_levels, level_sizes[], hashes[])
 *   index_stats.json   - summary counts, export_bytes, export_sha256 (firmware SHA), merkle_root
 *
 * SHA-256 implementation matches leanify/fw/lk_pin.inc verbatim.
 * Pin digest v1 (LKP1) matches leanify/fw/lk_pin.inc and leanify/pins.py bit-for-bit.
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

/* ------------------------------------------------------------------ SHA-256 (verbatim from lk_pin.inc) */

typedef struct {
  u32 h[8];
  u32 n;
  u64 len;
  u8 b[64];
} sha_t;

static const u32 sha_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static inline u32 ror32(u32 x, u32 r) { return (x >> r) | (x << (32 - r)); }

static void sha_block(sha_t *s, const u8 *p) {
  u32 w[64];
  for (u32 i = 0; i < 16; i++)
    w[i] = (u32)p[4 * i] << 24 | (u32)p[4 * i + 1] << 16 | (u32)p[4 * i + 2] << 8 | p[4 * i + 3];
  for (u32 i = 16; i < 64; i++) {
    u32 s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    u32 s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  u32 a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];
  for (u32 i = 0; i < 64; i++) {
    u32 t1 = h + (ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)) + ((e & f) ^ (~e & g)) + sha_k[i] + w[i];
    u32 t2 = (ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
  s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static void sha_init(sha_t *s) {
  static const u32 iv[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
  memcpy(s->h, iv, sizeof iv);
  s->n = 0;
  s->len = 0;
}

static void sha_put(sha_t *s, const u8 *p, size_t n) {
  s->len += n;
  if (s->n && s->n + n >= 64) {
    size_t k = 64 - s->n;
    memcpy(s->b + s->n, p, k);
    sha_block(s, s->b);
    p += k;
    n -= k;
    s->n = 0;
  }
  while (n >= 64) {
    sha_block(s, p);
    p += 64;
    n -= 64;
  }
  if (n) {
    memcpy(s->b + s->n, p, n);
    s->n += (u32)n;
  }
}

static inline void sha_byte(sha_t *s, u8 c) { sha_put(s, &c, 1); }

static inline void sha_u32(sha_t *s, u32 x) {
  u8 b[4] = {(u8)x, (u8)(x >> 8), (u8)(x >> 16), (u8)(x >> 24)};
  sha_put(s, b, 4);
}

static void sha_done_bytes(sha_t *s, u8 out[32]) {
  u64 bits = s->len * 8u;
  u8 pad = 0x80, z = 0;
  sha_put(s, &pad, 1);
  while (s->n != 56) sha_put(s, &z, 1);
  u8 lb[8];
  for (u32 i = 0; i < 8; i++) lb[i] = (u8)(bits >> (56 - 8 * i));
  sha_put(s, lb, 8);
  for (u32 i = 0; i < 8; i++) {
    out[4 * i]     = (u8)(s->h[i] >> 24);
    out[4 * i + 1] = (u8)(s->h[i] >> 16);
    out[4 * i + 2] = (u8)(s->h[i] >> 8);
    out[4 * i + 3] = (u8)(s->h[i]);
  }
}

static void hex_encode(const u8 d[32], char out[65]) {
  static const char *H = "0123456789abcdef";
  for (int i = 0; i < 32; i++) {
    out[2 * i]     = H[d[i] >> 4];
    out[2 * i + 1] = H[d[i] & 15];
  }
  out[64] = '\0';
}

/* ------------------------------------------------------------------ utilities */

static void die(const char *msg) {
  fprintf(stderr, "mlib_index: fatal: %s\n", msg);
  exit(1);
}

static void *xmalloc(size_t n) {
  void *p = malloc(n ? n : 1);
  if (!p) die("out of memory");
  return p;
}

static void *xrealloc(void *p, size_t n) {
  void *q = realloc(p, n ? n : 1);
  if (!q) die("out of memory");
  return q;
}

typedef struct {
  u8 *buf;
  size_t len, cap;
} bytes_t;

static void b_push(bytes_t *b, const void *p, size_t n) {
  if (b->len + n > b->cap) {
    size_t nc = b->cap ? b->cap * 2 : 256;
    while (nc < b->len + n) nc *= 2;
    b->buf = xrealloc(b->buf, nc);
    b->cap = nc;
  }
  memcpy(b->buf + b->len, p, n);
  b->len += n;
}

static inline void b_byte(bytes_t *b, u8 c) { b_push(b, &c, 1); }

typedef struct {
  u32 *v;
  u32 len, cap;
} u32vec_t;

static void u32v_push(u32vec_t *a, u32 x) {
  if (a->len == a->cap) {
    a->cap = a->cap ? a->cap * 2 : 16;
    a->v = xrealloc(a->v, (size_t)a->cap * sizeof(u32));
  }
  a->v[a->len++] = x;
}

/* ------------------------------------------------------------------ minimal JSON reader */

typedef struct {
  const char *p;
  const char *end;
} jp_t;

static inline void j_ws(jp_t *j) {
  while (j->p < j->end && (*j->p == ' ' || *j->p == '\t' || *j->p == '\r' || *j->p == '\n')) j->p++;
}

static int j_expect(jp_t *j, char c) {
  j_ws(j);
  if (j->p >= j->end || *j->p != c) return 0;
  j->p++;
  return 1;
}

static u32 j_u32(jp_t *j) {
  j_ws(j);
  if (j->p >= j->end || !isdigit((unsigned char)*j->p)) die("expected uint");
  u64 v = 0;
  while (j->p < j->end && isdigit((unsigned char)*j->p)) {
    v = v * 10 + (u64)(*j->p++ - '0');
  }
  return (u32)v;
}

static int j_bool(jp_t *j) {
  j_ws(j);
  if (j->end - j->p >= 4 && memcmp(j->p, "true", 4) == 0) { j->p += 4; return 1; }
  if (j->end - j->p >= 5 && memcmp(j->p, "false", 5) == 0) { j->p += 5; return 0; }
  die("expected bool");
  return 0;
}

static u32 parse_hex4(const char *p) {
  u32 v = 0;
  for (int i = 0; i < 4; i++) {
    char c = p[i];
    v <<= 4;
    if (c >= '0' && c <= '9') v |= (u32)(c - '0');
    else if (c >= 'a' && c <= 'f') v |= (u32)(c - 'a' + 10);
    else if (c >= 'A' && c <= 'F') v |= (u32)(c - 'A' + 10);
    else die("bad unicode escape");
  }
  return v;
}

static void emit_utf8(bytes_t *out, u32 cp) {
  if (cp < 0x80) {
    b_byte(out, (u8)cp);
  } else if (cp < 0x800) {
    b_byte(out, (u8)(0xC0 | (cp >> 6)));
    b_byte(out, (u8)(0x80 | (cp & 0x3F)));
  } else if (cp < 0x10000) {
    b_byte(out, (u8)(0xE0 | (cp >> 12)));
    b_byte(out, (u8)(0x80 | ((cp >> 6) & 0x3F)));
    b_byte(out, (u8)(0x80 | (cp & 0x3F)));
  } else {
    b_byte(out, (u8)(0xF0 | (cp >> 18)));
    b_byte(out, (u8)(0x80 | ((cp >> 12) & 0x3F)));
    b_byte(out, (u8)(0x80 | ((cp >> 6) & 0x3F)));
    b_byte(out, (u8)(0x80 | (cp & 0x3F)));
  }
}

static void j_str(jp_t *j, bytes_t *out) {
  out->len = 0;
  if (!j_expect(j, '"')) die("expected string");
  while (j->p < j->end) {
    char c = *j->p++;
    if (c == '"') return;
    if (c != '\\') {
      b_byte(out, (u8)c);
      continue;
    }
    if (j->p >= j->end) die("unterminated escape");
    char e = *j->p++;
    switch (e) {
    case '"': b_byte(out, '"'); break;
    case '\\': b_byte(out, '\\'); break;
    case '/': b_byte(out, '/'); break;
    case 'b': b_byte(out, '\b'); break;
    case 'f': b_byte(out, '\f'); break;
    case 'n': b_byte(out, '\n'); break;
    case 'r': b_byte(out, '\r'); break;
    case 't': b_byte(out, '\t'); break;
    case 'u': {
      if (j->end - j->p < 4) die("short unicode escape");
      u32 cp = parse_hex4(j->p);
      j->p += 4;
      if (cp >= 0xD800 && cp <= 0xDBFF && j->end - j->p >= 6 && j->p[0] == '\\' && j->p[1] == 'u') {
        u32 lo = parse_hex4(j->p + 2);
        if (lo >= 0xDC00 && lo <= 0xDFFF) {
          j->p += 6;
          cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
        }
      }
      emit_utf8(out, cp);
      break;
    }
    default: die("unknown json escape");
    }
  }
  die("unterminated string");
}

static void j_skip(jp_t *j);
static void j_skip(jp_t *j) {
  j_ws(j);
  if (j->p >= j->end) die("unexpected eof in j_skip");
  char c = *j->p;
  if (c == '"') {
    j->p++;
    while (j->p < j->end) {
      char x = *j->p++;
      if (x == '\\') { if (j->p < j->end) j->p++; }
      else if (x == '"') return;
    }
    die("unterminated string in skip");
  } else if (c == '{') {
    j->p++;
    j_ws(j);
    if (j->p < j->end && *j->p == '}') { j->p++; return; }
    for (;;) {
      j_skip(j);
      if (!j_expect(j, ':')) die("skip obj :");
      j_skip(j);
      j_ws(j);
      if (j->p < j->end && *j->p == ',') { j->p++; continue; }
      if (!j_expect(j, '}')) die("skip obj }");
      return;
    }
  } else if (c == '[') {
    j->p++;
    j_ws(j);
    if (j->p < j->end && *j->p == ']') { j->p++; return; }
    for (;;) {
      j_skip(j);
      j_ws(j);
      if (j->p < j->end && *j->p == ',') { j->p++; continue; }
      if (!j_expect(j, ']')) die("skip arr ]");
      return;
    }
  } else {
    while (j->p < j->end && *j->p != ',' && *j->p != '}' && *j->p != ']' && !isspace((unsigned char)*j->p)) j->p++;
  }
}

static void j_u32_list(jp_t *j, u32vec_t *out) {
  out->len = 0;
  if (!j_expect(j, '[')) die("expected [");
  j_ws(j);
  if (j->p < j->end && *j->p == ']') { j->p++; return; }
  for (;;) {
    u32v_push(out, j_u32(j));
    j_ws(j);
    if (j->p < j->end && *j->p == ',') { j->p++; continue; }
    if (!j_expect(j, ']')) die("expected ]");
    return;
  }
}

static int key_eq(const bytes_t *k, const char *s) {
  size_t n = strlen(s);
  return k->len == n && memcmp(k->buf, s, n) == 0;
}

/* ------------------------------------------------------------------ global tables */

/* Names */
typedef struct {
  u8 kind;     /* 0=anon, 1=str, 2=num */
  u32 pre;
  u32 num;     /* if kind==2, or len if kind==1 */
  u64 str_off; /* offset in name_str_pool if kind==1 */
} name_rec_t;

static name_rec_t *names = NULL;
static u32 n_names = 0, cap_names = 0;
static u32 *name_declared = NULL; /* 0 = undeclared, else decl_idx + 1 */
static char *name_pool = NULL;
static size_t name_pool_len = 0, name_pool_cap = 0;

static void ensure_name(u32 idx) {
  if (idx >= cap_names) {
    u32 nc = cap_names ? cap_names * 2 : 65536;
    while (nc <= idx) nc *= 2;
    names = xrealloc(names, (size_t)nc * sizeof(name_rec_t));
    name_declared = xrealloc(name_declared, (size_t)nc * sizeof(u32));
    memset(names + cap_names, 0, (size_t)(nc - cap_names) * sizeof(name_rec_t));
    memset(name_declared + cap_names, 0, (size_t)(nc - cap_names) * sizeof(u32));
    cap_names = nc;
  }
  if (idx + 1 > n_names) n_names = idx + 1;
}

static u64 pool_str(const u8 *s, size_t len) {
  if (name_pool_len + len + 1 > name_pool_cap) {
    size_t nc = name_pool_cap ? name_pool_cap * 2 : (1u << 20);
    while (nc < name_pool_len + len + 1) nc *= 2;
    name_pool = xrealloc(name_pool, nc);
    name_pool_cap = nc;
  }
  u64 off = name_pool_len;
  memcpy(name_pool + off, s, len);
  name_pool[off + len] = '\0';
  name_pool_len += len + 1;
  return off;
}

static void pin_name(sha_t *s, u32 n) {
  u32 comps[256], k = 0;
  while (n && k < 256) {
    comps[k++] = n;
    n = names[n].pre;
  }
  for (u32 i = k; i-- > 0;) {
    const name_rec_t *nr = &names[comps[i]];
    if (nr->kind == 1) {
      sha_byte(s, 1);
      sha_u32(s, nr->num);
      sha_put(s, (const u8 *)(name_pool + nr->str_off), nr->num);
    } else {
      sha_byte(s, 2);
      sha_u32(s, nr->num);
    }
  }
  sha_byte(s, 0);
}

static void pin_nlist(sha_t *s, const u32vec_t *xs) {
  sha_u32(s, xs->len);
  for (u32 i = 0; i < xs->len; i++) pin_name(s, xs->v[i]);
}

static void format_dotted_name(u32 n, bytes_t *out) {
  out->len = 0;
  u32 comps[256], k = 0;
  while (n && k < 256) {
    comps[k++] = n;
    n = names[n].pre;
  }
  for (u32 i = k; i-- > 0;) {
    if (out->len) b_byte(out, '.');
    const name_rec_t *nr = &names[comps[i]];
    if (nr->kind == 1) {
      b_push(out, name_pool + nr->str_off, nr->num);
    } else {
      char buf[32];
      int m = snprintf(buf, sizeof buf, "%u", nr->num);
      b_push(out, buf, (size_t)m);
    }
  }
  b_byte(out, 0);
}

/* Levels: 32-byte digests */
static u8 *level_dig = NULL; /* 32 * cap_levels */
static u32 n_levels = 0, cap_levels = 0;

static void ensure_level(u32 idx) {
  if (idx >= cap_levels) {
    u32 nc = cap_levels ? cap_levels * 2 : 4096;
    while (nc <= idx) nc *= 2;
    level_dig = xrealloc(level_dig, (size_t)nc * 32);
    cap_levels = nc;
  }
  if (idx + 1 > n_levels) n_levels = idx + 1;
}

/* Exprs: 32-byte digest + compact children for DAG traversal */
enum {
  EK_NONE = 0,
  EK_CONST = 1,
  EK_1 = 2, /* mdata / proj -> c0 */
  EK_2 = 3, /* app / lam / pi -> c0, c1 */
  EK_3 = 4  /* let -> c0, c1, c2 */
};

static u8 *expr_dig = NULL;   /* 32 * cap_exprs */
static u8 *expr_ck = NULL;    /* EK_* */
static u32 *expr_c0 = NULL;
static u32 *expr_c1 = NULL;
static u32 *expr_c2 = NULL;
static u32 *expr_stamp = NULL;
static u32 n_exprs = 0, cap_exprs = 0;
static u32 cur_stamp = 0;

static void ensure_expr(u32 idx) {
  if (idx >= cap_exprs) {
    u32 nc = cap_exprs ? (cap_exprs < (1u << 26) ? cap_exprs * 2 : cap_exprs + (1u << 25)) : (1u << 20);
    while (nc <= idx) nc = nc < (1u << 26) ? nc * 2 : nc + (1u << 25);
    expr_dig = xrealloc(expr_dig, (size_t)nc * 32);
    expr_ck = xrealloc(expr_ck, (size_t)nc);
    expr_c0 = xrealloc(expr_c0, (size_t)nc * sizeof(u32));
    expr_c1 = xrealloc(expr_c1, (size_t)nc * sizeof(u32));
    expr_c2 = xrealloc(expr_c2, (size_t)nc * sizeof(u32));
    expr_stamp = xrealloc(expr_stamp, (size_t)nc * sizeof(u32));
    memset(expr_stamp + cap_exprs, 0, (size_t)(nc - cap_exprs) * sizeof(u32));
    cap_exprs = nc;
  }
  if (idx + 1 > n_exprs) n_exprs = idx + 1;
}

/* Decls */
typedef struct {
  u32 decl_idx;
  u8 kind; /* 0=axiom, 1=def, 2=thm, 3=opaque, 4=quot, 5=inductive */
  u8 pin[32];
  char *primary_name;
  u32 *all_names;
  u32 n_all_names;
  u32 *deps;
  u32 n_deps;
} decl_rec_t;

static decl_rec_t *decls = NULL;
static u32 n_decls = 0, cap_decls = 0;
static u32 *decl_mark = NULL;
static u32 cur_dmark = 0;

static decl_rec_t *push_decl(void) {
  if (n_decls == cap_decls) {
    u32 nc = cap_decls ? cap_decls * 2 : 65536;
    decls = xrealloc(decls, (size_t)nc * sizeof(decl_rec_t));
    decl_mark = xrealloc(decl_mark, (size_t)nc * sizeof(u32));
    memset(decl_mark + cap_decls, 0, (size_t)(nc - cap_decls) * sizeof(u32));
    cap_decls = nc;
  }
  decl_rec_t *d = &decls[n_decls];
  memset(d, 0, sizeof *d);
  d->decl_idx = n_decls++;
  return d;
}

/* DFS stack for consts walk */
static u32 *dfs_stk = NULL;
static size_t dfs_cap = 0;

static void dfs_push(size_t *sp, u32 x) {
  if (*sp == dfs_cap) {
    dfs_cap = dfs_cap ? dfs_cap * 2 : 65536;
    dfs_stk = xrealloc(dfs_stk, dfs_cap * sizeof(u32));
  }
  dfs_stk[(*sp)++] = x;
}

static void collect_deps(const u32 *roots, u32 nroots, u32 self_decl, u32vec_t *out_deps) {
  out_deps->len = 0;
  if (++cur_stamp == 0) {
    memset(expr_stamp, 0, (size_t)n_exprs * sizeof(u32));
    cur_stamp = 1;
  }
  if (++cur_dmark == 0) {
    memset(decl_mark, 0, (size_t)cap_decls * sizeof(u32));
    cur_dmark = 1;
  }
  size_t sp = 0;
  for (u32 i = 0; i < nroots; i++) dfs_push(&sp, roots[i]);
  while (sp) {
    u32 x = dfs_stk[--sp];
    if (expr_stamp[x] == cur_stamp) continue;
    expr_stamp[x] = cur_stamp;
    u8 k = expr_ck[x];
    if (k == EK_CONST) {
      u32 nm = expr_c0[x];
      u32 r = nm < cap_names ? name_declared[nm] : 0;
      if (r && r - 1 != self_decl) {
        u32 dj = r - 1;
        if (decl_mark[dj] != cur_dmark) {
          decl_mark[dj] = cur_dmark;
          u32v_push(out_deps, dj);
        }
      }
    } else if (k == EK_1) {
      dfs_push(&sp, expr_c0[x]);
    } else if (k == EK_2) {
      dfs_push(&sp, expr_c0[x]);
      dfs_push(&sp, expr_c1[x]);
    } else if (k == EK_3) {
      dfs_push(&sp, expr_c0[x]);
      dfs_push(&sp, expr_c1[x]);
      dfs_push(&sp, expr_c2[x]);
    }
  }
}

static int cmp_dig32(const void *a, const void *b) {
  return memcmp(a, b, 32);
}

static int cmp_u32(const void *a, const void *b) {
  u32 x = *(const u32 *)a, y = *(const u32 *)b;
  return x < y ? -1 : x > y ? 1 : 0;
}

/* ------------------------------------------------------------------ offset writers */

typedef struct {
  FILE *f;
  u64 next_idx;
} offw_t;

static offw_t f_noffs, f_loffs, f_eoffs, f_doffs;

static void open_offw(offw_t *w, const char *p) {
  w->f = fopen(p, "wb");
  if (!w->f) die("cannot open offset file");
  setvbuf(w->f, NULL, _IOFBF, 1 << 20);
  w->next_idx = 0;
}

static inline void write_off_at(offw_t *w, u64 idx, u64 off) {
  if (idx != w->next_idx) {
    if (fseeko(w->f, (off_t)(idx * sizeof(u64)), SEEK_SET) != 0) die("fseeko failed");
  }
  if (fwrite(&off, sizeof(u64), 1, w->f) != 1) die("fwrite off failed");
  w->next_idx = idx + 1;
}

/* ------------------------------------------------------------------ parse records */

static bytes_t tmp_k, tmp_k2, tmp_s, tmp_s2;
static u32vec_t tmp_v1, tmp_v2, tmp_deps, tmp_roots;

static void handle_name(jp_t *j, u64 off) {
  u32 idx = 0, pre = 0, num = 0;
  u8 kind = 0;
  tmp_s.len = 0;
  for (;;) {
    j_str(j, &tmp_k);
    if (!j_expect(j, ':')) die("name :");
    if (key_eq(&tmp_k, "in")) {
      idx = j_u32(j);
    } else if (key_eq(&tmp_k, "str")) {
      kind = 1;
      if (!j_expect(j, '{')) die("name.str {");
      for (;;) {
        j_str(j, &tmp_k2);
        if (!j_expect(j, ':')) die("name.str :");
        if (key_eq(&tmp_k2, "pre")) pre = j_u32(j);
        else if (key_eq(&tmp_k2, "str")) j_str(j, &tmp_s);
        else j_skip(j);
        j_ws(j);
        if (j->p < j->end && *j->p == ',') { j->p++; continue; }
        if (!j_expect(j, '}')) die("name.str }");
        break;
      }
    } else if (key_eq(&tmp_k, "num")) {
      kind = 2;
      if (!j_expect(j, '{')) die("name.num {");
      for (;;) {
        j_str(j, &tmp_k2);
        if (!j_expect(j, ':')) die("name.num :");
        if (key_eq(&tmp_k2, "pre")) pre = j_u32(j);
        else if (key_eq(&tmp_k2, "i")) num = j_u32(j);
        else j_skip(j);
        j_ws(j);
        if (j->p < j->end && *j->p == ',') { j->p++; continue; }
        if (!j_expect(j, '}')) die("name.num }");
        break;
      }
    } else {
      j_skip(j);
    }
    j_ws(j);
    if (j->p < j->end && *j->p == ',') { j->p++; continue; }
    if (!j_expect(j, '}')) die("name }");
    break;
  }
  ensure_name(idx);
  names[idx].kind = kind;
  names[idx].pre = pre;
  if (kind == 1) {
    names[idx].num = (u32)tmp_s.len;
    names[idx].str_off = pool_str(tmp_s.buf, tmp_s.len);
  } else {
    names[idx].num = num;
    names[idx].str_off = 0;
  }
  write_off_at(&f_noffs, idx, off);
}

static void handle_level(jp_t *j, u64 off) {
  u32 idx = 0, a = 0, b = 0;
  u8 kind = 0;
  for (;;) {
    j_str(j, &tmp_k);
    if (!j_expect(j, ':')) die("level :");
    if (key_eq(&tmp_k, "il")) {
      idx = j_u32(j);
    } else if (key_eq(&tmp_k, "succ")) {
      kind = 1; a = j_u32(j);
    } else if (key_eq(&tmp_k, "max")) {
      kind = 2; j_u32_list(j, &tmp_v1); a = tmp_v1.v[0]; b = tmp_v1.v[1];
    } else if (key_eq(&tmp_k, "imax")) {
      kind = 3; j_u32_list(j, &tmp_v1); a = tmp_v1.v[0]; b = tmp_v1.v[1];
    } else if (key_eq(&tmp_k, "param")) {
      kind = 4; a = j_u32(j);
    } else {
      j_skip(j);
    }
    j_ws(j);
    if (j->p < j->end && *j->p == ',') { j->p++; continue; }
    if (!j_expect(j, '}')) die("level }");
    break;
  }
  ensure_level(idx);
  sha_t s;
  sha_init(&s);
  sha_byte(&s, 'L');
  sha_byte(&s, kind);
  if (kind == 1) sha_put(&s, level_dig + (size_t)a * 32, 32);
  else if (kind == 2 || kind == 3) {
    sha_put(&s, level_dig + (size_t)a * 32, 32);
    sha_put(&s, level_dig + (size_t)b * 32, 32);
  } else if (kind == 4) {
    pin_name(&s, a);
  }
  sha_done_bytes(&s, level_dig + (size_t)idx * 32);
  write_off_at(&f_loffs, idx, off);
}

static void decimal_to_limbs(const u8 *s, size_t len, u32vec_t *limbs) {
  limbs->len = 0;
  for (size_t i = 0; i < len; i++) {
    u64 carry = (u64)(s[i] - '0');
    for (u32 k = 0; k < limbs->len; k++) {
      u64 v = (u64)limbs->v[k] * 10u + carry;
      limbs->v[k] = (u32)(v & 0xFFFFFFFFu);
      carry = v >> 32;
    }
    if (carry) u32v_push(limbs, (u32)carry);
  }
}

static void handle_expr(jp_t *j, u64 off) {
  u32 idx = 0;
  u8 ekind = 255;
  u32 f0 = 0, f1 = 0, f2 = 0, f3 = 0;
  tmp_v1.len = 0;
  tmp_s.len = 0;
  for (;;) {
    j_str(j, &tmp_k);
    if (!j_expect(j, ':')) die("expr :");
    if (key_eq(&tmp_k, "ie")) {
      idx = j_u32(j);
    } else if (key_eq(&tmp_k, "bvar")) {
      ekind = 0; f0 = j_u32(j);
    } else if (key_eq(&tmp_k, "sort")) {
      ekind = 1; f0 = j_u32(j);
    } else if (key_eq(&tmp_k, "const")) {
      ekind = 2;
      if (!j_expect(j, '{')) die("const {");
      for (;;) {
        j_str(j, &tmp_k2);
        if (!j_expect(j, ':')) die("const :");
        if (key_eq(&tmp_k2, "name")) f0 = j_u32(j);
        else if (key_eq(&tmp_k2, "us")) j_u32_list(j, &tmp_v1);
        else j_skip(j);
        j_ws(j);
        if (j->p < j->end && *j->p == ',') { j->p++; continue; }
        if (!j_expect(j, '}')) die("const }");
        break;
      }
    } else if (key_eq(&tmp_k, "app")) {
      ekind = 3;
      if (!j_expect(j, '{')) die("app {");
      for (;;) {
        j_str(j, &tmp_k2);
        if (!j_expect(j, ':')) die("app :");
        if (key_eq(&tmp_k2, "fn")) f0 = j_u32(j);
        else if (key_eq(&tmp_k2, "arg")) f1 = j_u32(j);
        else j_skip(j);
        j_ws(j);
        if (j->p < j->end && *j->p == ',') { j->p++; continue; }
        if (!j_expect(j, '}')) die("app }");
        break;
      }
    } else if (key_eq(&tmp_k, "lam") || key_eq(&tmp_k, "forallE")) {
      ekind = key_eq(&tmp_k, "lam") ? 4 : 5;
      if (!j_expect(j, '{')) die("binder {");
      for (;;) {
        j_str(j, &tmp_k2);
        if (!j_expect(j, ':')) die("binder :");
        if (key_eq(&tmp_k2, "type")) f0 = j_u32(j);
        else if (key_eq(&tmp_k2, "body")) f1 = j_u32(j);
        else j_skip(j);
        j_ws(j);
        if (j->p < j->end && *j->p == ',') { j->p++; continue; }
        if (!j_expect(j, '}')) die("binder }");
        break;
      }
    } else if (key_eq(&tmp_k, "letE")) {
      ekind = 6;
      if (!j_expect(j, '{')) die("letE {");
      for (;;) {
        j_str(j, &tmp_k2);
        if (!j_expect(j, ':')) die("letE :");
        if (key_eq(&tmp_k2, "type")) f0 = j_u32(j);
        else if (key_eq(&tmp_k2, "value")) f1 = j_u32(j);
        else if (key_eq(&tmp_k2, "body")) f2 = j_u32(j);
        else j_skip(j);
        j_ws(j);
        if (j->p < j->end && *j->p == ',') { j->p++; continue; }
        if (!j_expect(j, '}')) die("letE }");
        break;
      }
    } else if (key_eq(&tmp_k, "natVal")) {
      ekind = 7; j_str(j, &tmp_s);
    } else if (key_eq(&tmp_k, "strVal")) {
      ekind = 8; j_str(j, &tmp_s);
    } else if (key_eq(&tmp_k, "mdata")) {
      ekind = 9;
      if (!j_expect(j, '{')) die("mdata {");
      for (;;) {
        j_str(j, &tmp_k2);
        if (!j_expect(j, ':')) die("mdata :");
        if (key_eq(&tmp_k2, "expr")) f0 = j_u32(j);
        else if (key_eq(&tmp_k2, "data")) {
          const char *ds = j->p;
          j_skip(j);
          tmp_s.len = 0;
          b_push(&tmp_s, ds, (size_t)(j->p - ds));
        } else j_skip(j);
        j_ws(j);
        if (j->p < j->end && *j->p == ',') { j->p++; continue; }
        if (!j_expect(j, '}')) die("mdata }");
        break;
      }
    } else if (key_eq(&tmp_k, "proj")) {
      ekind = 10;
      if (!j_expect(j, '{')) die("proj {");
      for (;;) {
        j_str(j, &tmp_k2);
        if (!j_expect(j, ':')) die("proj :");
        if (key_eq(&tmp_k2, "typeName")) f0 = j_u32(j);
        else if (key_eq(&tmp_k2, "idx")) f1 = j_u32(j);
        else if (key_eq(&tmp_k2, "struct")) f2 = j_u32(j);
        else j_skip(j);
        j_ws(j);
        if (j->p < j->end && *j->p == ',') { j->p++; continue; }
        if (!j_expect(j, '}')) die("proj }");
        break;
      }
    } else {
      j_skip(j);
    }
    j_ws(j);
    if (j->p < j->end && *j->p == ',') { j->p++; continue; }
    if (!j_expect(j, '}')) die("expr }");
    break;
  }
  (void)f3;
  ensure_expr(idx);
  sha_t s;
  sha_init(&s);
  sha_byte(&s, 'E');
  sha_byte(&s, ekind);
  switch (ekind) {
  case 0: /* bvar */
    sha_u32(&s, f0);
    expr_ck[idx] = EK_NONE;
    break;
  case 1: /* sort */
    sha_put(&s, level_dig + (size_t)f0 * 32, 32);
    expr_ck[idx] = EK_NONE;
    break;
  case 2: /* const */
    pin_name(&s, f0);
    sha_u32(&s, tmp_v1.len);
    for (u32 i = 0; i < tmp_v1.len; i++) sha_put(&s, level_dig + (size_t)tmp_v1.v[i] * 32, 32);
    expr_ck[idx] = EK_CONST;
    expr_c0[idx] = f0;
    break;
  case 3: /* app */
  case 4: /* lam */
  case 5: /* forallE */
    sha_put(&s, expr_dig + (size_t)f0 * 32, 32);
    sha_put(&s, expr_dig + (size_t)f1 * 32, 32);
    expr_ck[idx] = EK_2;
    expr_c0[idx] = f0;
    expr_c1[idx] = f1;
    break;
  case 6: /* letE */
    sha_put(&s, expr_dig + (size_t)f0 * 32, 32);
    sha_put(&s, expr_dig + (size_t)f1 * 32, 32);
    sha_put(&s, expr_dig + (size_t)f2 * 32, 32);
    expr_ck[idx] = EK_3;
    expr_c0[idx] = f0;
    expr_c1[idx] = f1;
    expr_c2[idx] = f2;
    break;
  case 7: /* natVal */
    decimal_to_limbs(tmp_s.buf, tmp_s.len, &tmp_v2);
    sha_u32(&s, tmp_v2.len);
    for (u32 i = 0; i < tmp_v2.len; i++) sha_u32(&s, tmp_v2.v[i]);
    expr_ck[idx] = EK_NONE;
    break;
  case 8: /* strVal */
    sha_u32(&s, (u32)tmp_s.len);
    sha_put(&s, tmp_s.buf, tmp_s.len);
    expr_ck[idx] = EK_NONE;
    break;
  case 9: /* mdata */
    sha_u32(&s, (u32)tmp_s.len);
    sha_put(&s, tmp_s.buf, tmp_s.len);
    sha_put(&s, expr_dig + (size_t)f0 * 32, 32);
    expr_ck[idx] = EK_1;
    expr_c0[idx] = f0;
    break;
  case 10: /* proj */
    pin_name(&s, f0);
    sha_u32(&s, f1);
    sha_put(&s, expr_dig + (size_t)f2 * 32, 32);
    expr_ck[idx] = EK_1;
    expr_c0[idx] = f2;
    break;
  default:
    die("unknown expr kind");
  }
  sha_done_bytes(&s, expr_dig + (size_t)idx * 32);
  write_off_at(&f_eoffs, idx, off);
}

/* Inductive temp structs */
typedef struct {
  u32 name, type, numParams, numIndices, numNested;
  u8 flags;
  u32vec_t lps, all, ctors;
} ind_ty_t;

typedef struct {
  u32 name, type, induct, cidx, numParams, numFields;
  u8 isUnsafe;
  u32vec_t lps;
} ind_ct_t;

typedef struct {
  u32 ctor, nfields, rhs;
} ind_rule_t;

typedef struct {
  u32 name, type, numParams, numIndices, numMotives, numMinors;
  u8 flags;
  u32vec_t lps, all;
  ind_rule_t *rules;
  u32 n_rules, cap_rules;
} ind_rc_t;

static void finalize_decl_pin(decl_rec_t *dr, sha_t *s, const u32vec_t *roots) {
  collect_deps(roots->v, roots->len, dr->decl_idx, &tmp_deps);
  if (tmp_deps.len > 1) qsort(tmp_deps.v, tmp_deps.len, sizeof(u32), cmp_u32);
  dr->n_deps = tmp_deps.len;
  if (tmp_deps.len) {
    dr->deps = xmalloc((size_t)tmp_deps.len * sizeof(u32));
    memcpy(dr->deps, tmp_deps.v, (size_t)tmp_deps.len * sizeof(u32));
  }
  /* Gather sorted distinct dependency pin digests */
  u8 *dv = tmp_deps.len ? xmalloc((size_t)tmp_deps.len * 32) : NULL;
  for (u32 i = 0; i < tmp_deps.len; i++) memcpy(dv + (size_t)i * 32, decls[tmp_deps.v[i]].pin, 32);
  if (tmp_deps.len > 1) qsort(dv, tmp_deps.len, 32, cmp_dig32);
  u32 ndist = 0;
  for (u32 i = 0; i < tmp_deps.len; i++)
    if (i == 0 || memcmp(dv + (size_t)(i - 1) * 32, dv + (size_t)i * 32, 32) != 0) ndist++;
  sha_u32(s, ndist);
  for (u32 i = 0; i < tmp_deps.len; i++)
    if (i == 0 || memcmp(dv + (size_t)(i - 1) * 32, dv + (size_t)i * 32, 32) != 0)
      sha_put(s, dv + (size_t)i * 32, 32);
  free(dv);
  sha_done_bytes(s, dr->pin);
}

static void handle_decl(jp_t *j, const bytes_t *dk, u64 off) {
  decl_rec_t *dr = push_decl();
  write_off_at(&f_doffs, dr->decl_idx, off);
  tmp_roots.len = 0;

  if (key_eq(dk, "axiom") || key_eq(dk, "def") || key_eq(dk, "thm") || key_eq(dk, "opaque") || key_eq(dk, "quot")) {
    u32 name = 0, ty = 0, val = 0, hh = 0;
    u8 hk = 0, safety = 0, is_unsafe = 0, qkind = 0;
    int has_val = 0;
    tmp_v1.len = 0; /* levelParams */
    tmp_v2.len = 0; /* all */
    if (!j_expect(j, '{')) die("decl {");
    for (;;) {
      j_str(j, &tmp_k2);
      if (!j_expect(j, ':')) die("decl :");
      if (key_eq(&tmp_k2, "name")) name = j_u32(j);
      else if (key_eq(&tmp_k2, "levelParams")) j_u32_list(j, &tmp_v1);
      else if (key_eq(&tmp_k2, "type")) ty = j_u32(j);
      else if (key_eq(&tmp_k2, "value")) { val = j_u32(j); has_val = 1; }
      else if (key_eq(&tmp_k2, "all")) j_u32_list(j, &tmp_v2);
      else if (key_eq(&tmp_k2, "isUnsafe")) is_unsafe = (u8)j_bool(j);
      else if (key_eq(&tmp_k2, "hints")) {
        j_ws(j);
        if (j->p < j->end && *j->p == '"') {
          j_str(j, &tmp_s);
          hk = key_eq(&tmp_s, "opaque") ? 0 : 1;
          hh = 0;
        } else {
          if (!j_expect(j, '{')) die("hints {");
          j_str(j, &tmp_s);
          if (!j_expect(j, ':')) die("hints :");
          hk = 2;
          hh = j_u32(j);
          if (!j_expect(j, '}')) die("hints }");
        }
      } else if (key_eq(&tmp_k2, "safety")) {
        j_str(j, &tmp_s);
        safety = key_eq(&tmp_s, "safe") ? 0 : key_eq(&tmp_s, "unsafe") ? 1 : 2;
      } else if (key_eq(&tmp_k2, "kind")) {
        j_str(j, &tmp_s);
        qkind = key_eq(&tmp_s, "type") ? 0 : key_eq(&tmp_s, "ctor") ? 1 : key_eq(&tmp_s, "lift") ? 2 : 3;
      } else {
        j_skip(j);
      }
      j_ws(j);
      if (j->p < j->end && *j->p == ',') { j->p++; continue; }
      if (!j_expect(j, '}')) die("decl }");
      break;
    }
    if (!j_expect(j, '}')) die("decl outer }");

    u8 dkind = key_eq(dk, "axiom") ? 0 : key_eq(dk, "def") ? 1 : key_eq(dk, "thm") ? 2
             : key_eq(dk, "opaque") ? 3 : 4;
    dr->kind = dkind;
    format_dotted_name(name, &tmp_s2);
    dr->primary_name = strdup((const char *)tmp_s2.buf);
    dr->n_all_names = 1;
    dr->all_names = xmalloc(sizeof(u32));
    dr->all_names[0] = name;
    if (name < cap_names && !name_declared[name]) name_declared[name] = dr->decl_idx + 1;

    u32v_push(&tmp_roots, ty);
    if (has_val) u32v_push(&tmp_roots, val);

    sha_t s;
    sha_init(&s);
    sha_put(&s, (const u8 *)"LKP1", 4);
    sha_byte(&s, dkind);
    pin_name(&s, name);
    pin_nlist(&s, &tmp_v1);
    sha_put(&s, expr_dig + (size_t)ty * 32, 32);
    if (dkind == 0) {
      sha_byte(&s, is_unsafe);
    } else if (dkind == 1) {
      sha_put(&s, expr_dig + (size_t)val * 32, 32);
      sha_byte(&s, hk);
      sha_u32(&s, hh);
      sha_byte(&s, safety);
      pin_nlist(&s, &tmp_v2);
    } else if (dkind == 2) {
      sha_put(&s, expr_dig + (size_t)val * 32, 32);
      pin_nlist(&s, &tmp_v2);
    } else if (dkind == 3) {
      sha_put(&s, expr_dig + (size_t)val * 32, 32);
      sha_byte(&s, is_unsafe);
      pin_nlist(&s, &tmp_v2);
    } else {
      sha_byte(&s, qkind);
    }
    finalize_decl_pin(dr, &s, &tmp_roots);
  } else if (key_eq(dk, "inductive")) {
    dr->kind = 5;
    ind_ty_t *tys = NULL; u32 nt = 0, ct_ty = 0;
    ind_ct_t *cts = NULL; u32 nc = 0, ct_ct = 0;
    ind_rc_t *rcs = NULL; u32 nr = 0, ct_rc = 0;

    if (!j_expect(j, '{')) die("ind {");
    for (;;) {
      j_str(j, &tmp_k2);
      if (!j_expect(j, ':')) die("ind :");
      if (key_eq(&tmp_k2, "types")) {
        if (!j_expect(j, '[')) die("types [");
        j_ws(j);
        if (j->p < j->end && *j->p == ']') { j->p++; }
        else for (;;) {
          if (nt == ct_ty) { ct_ty = ct_ty ? ct_ty * 2 : 4; tys = xrealloc(tys, ct_ty * sizeof *tys); }
          ind_ty_t *t = &tys[nt++];
          memset(t, 0, sizeof *t);
          if (!j_expect(j, '{')) die("ty {");
          for (;;) {
            j_str(j, &tmp_k);
            if (!j_expect(j, ':')) die("ty :");
            if (key_eq(&tmp_k, "name")) t->name = j_u32(j);
            else if (key_eq(&tmp_k, "levelParams")) j_u32_list(j, &t->lps);
            else if (key_eq(&tmp_k, "type")) t->type = j_u32(j);
            else if (key_eq(&tmp_k, "numParams")) t->numParams = j_u32(j);
            else if (key_eq(&tmp_k, "numIndices")) t->numIndices = j_u32(j);
            else if (key_eq(&tmp_k, "all")) j_u32_list(j, &t->all);
            else if (key_eq(&tmp_k, "ctors")) j_u32_list(j, &t->ctors);
            else if (key_eq(&tmp_k, "numNested")) t->numNested = j_u32(j);
            else if (key_eq(&tmp_k, "isRec")) { if (j_bool(j)) t->flags |= 1; }
            else if (key_eq(&tmp_k, "isUnsafe")) { if (j_bool(j)) t->flags |= 2; }
            else if (key_eq(&tmp_k, "isReflexive")) { if (j_bool(j)) t->flags |= 4; }
            else j_skip(j);
            j_ws(j);
            if (j->p < j->end && *j->p == ',') { j->p++; continue; }
            if (!j_expect(j, '}')) die("ty }");
            break;
          }
          j_ws(j);
          if (j->p < j->end && *j->p == ',') { j->p++; continue; }
          if (!j_expect(j, ']')) die("types ]");
          break;
        }
      } else if (key_eq(&tmp_k2, "ctors")) {
        if (!j_expect(j, '[')) die("ctors [");
        j_ws(j);
        if (j->p < j->end && *j->p == ']') { j->p++; }
        else for (;;) {
          if (nc == ct_ct) { ct_ct = ct_ct ? ct_ct * 2 : 8; cts = xrealloc(cts, ct_ct * sizeof *cts); }
          ind_ct_t *c = &cts[nc++];
          memset(c, 0, sizeof *c);
          if (!j_expect(j, '{')) die("ct {");
          for (;;) {
            j_str(j, &tmp_k);
            if (!j_expect(j, ':')) die("ct :");
            if (key_eq(&tmp_k, "name")) c->name = j_u32(j);
            else if (key_eq(&tmp_k, "levelParams")) j_u32_list(j, &c->lps);
            else if (key_eq(&tmp_k, "type")) c->type = j_u32(j);
            else if (key_eq(&tmp_k, "induct")) c->induct = j_u32(j);
            else if (key_eq(&tmp_k, "cidx")) c->cidx = j_u32(j);
            else if (key_eq(&tmp_k, "numParams")) c->numParams = j_u32(j);
            else if (key_eq(&tmp_k, "numFields")) c->numFields = j_u32(j);
            else if (key_eq(&tmp_k, "isUnsafe")) c->isUnsafe = (u8)j_bool(j);
            else j_skip(j);
            j_ws(j);
            if (j->p < j->end && *j->p == ',') { j->p++; continue; }
            if (!j_expect(j, '}')) die("ct }");
            break;
          }
          j_ws(j);
          if (j->p < j->end && *j->p == ',') { j->p++; continue; }
          if (!j_expect(j, ']')) die("ctors ]");
          break;
        }
      } else if (key_eq(&tmp_k2, "recs")) {
        if (!j_expect(j, '[')) die("recs [");
        j_ws(j);
        if (j->p < j->end && *j->p == ']') { j->p++; }
        else for (;;) {
          if (nr == ct_rc) { ct_rc = ct_rc ? ct_rc * 2 : 4; rcs = xrealloc(rcs, ct_rc * sizeof *rcs); }
          ind_rc_t *r = &rcs[nr++];
          memset(r, 0, sizeof *r);
          if (!j_expect(j, '{')) die("rc {");
          for (;;) {
            j_str(j, &tmp_k);
            if (!j_expect(j, ':')) die("rc :");
            if (key_eq(&tmp_k, "name")) r->name = j_u32(j);
            else if (key_eq(&tmp_k, "levelParams")) j_u32_list(j, &r->lps);
            else if (key_eq(&tmp_k, "type")) r->type = j_u32(j);
            else if (key_eq(&tmp_k, "all")) j_u32_list(j, &r->all);
            else if (key_eq(&tmp_k, "numParams")) r->numParams = j_u32(j);
            else if (key_eq(&tmp_k, "numIndices")) r->numIndices = j_u32(j);
            else if (key_eq(&tmp_k, "numMotives")) r->numMotives = j_u32(j);
            else if (key_eq(&tmp_k, "numMinors")) r->numMinors = j_u32(j);
            else if (key_eq(&tmp_k, "k")) { if (j_bool(j)) r->flags |= 1; }
            else if (key_eq(&tmp_k, "isUnsafe")) { if (j_bool(j)) r->flags |= 2; }
            else if (key_eq(&tmp_k, "rules")) {
              if (!j_expect(j, '[')) die("rules [");
              j_ws(j);
              if (j->p < j->end && *j->p == ']') { j->p++; }
              else for (;;) {
                if (r->n_rules == r->cap_rules) {
                  r->cap_rules = r->cap_rules ? r->cap_rules * 2 : 4;
                  r->rules = xrealloc(r->rules, r->cap_rules * sizeof(ind_rule_t));
                }
                ind_rule_t *ru = &r->rules[r->n_rules++];
                memset(ru, 0, sizeof *ru);
                if (!j_expect(j, '{')) die("rule {");
                for (;;) {
                  j_str(j, &tmp_s);
                  if (!j_expect(j, ':')) die("rule :");
                  if (key_eq(&tmp_s, "ctor")) ru->ctor = j_u32(j);
                  else if (key_eq(&tmp_s, "nfields")) ru->nfields = j_u32(j);
                  else if (key_eq(&tmp_s, "rhs")) ru->rhs = j_u32(j);
                  else j_skip(j);
                  j_ws(j);
                  if (j->p < j->end && *j->p == ',') { j->p++; continue; }
                  if (!j_expect(j, '}')) die("rule }");
                  break;
                }
                j_ws(j);
                if (j->p < j->end && *j->p == ',') { j->p++; continue; }
                if (!j_expect(j, ']')) die("rules ]");
                break;
              }
            } else j_skip(j);
            j_ws(j);
            if (j->p < j->end && *j->p == ',') { j->p++; continue; }
            if (!j_expect(j, '}')) die("rc }");
            break;
          }
          j_ws(j);
          if (j->p < j->end && *j->p == ',') { j->p++; continue; }
          if (!j_expect(j, ']')) die("recs ]");
          break;
        }
      } else {
        j_skip(j);
      }
      j_ws(j);
      if (j->p < j->end && *j->p == ',') { j->p++; continue; }
      if (!j_expect(j, '}')) die("ind }");
      break;
    }
    if (!j_expect(j, '}')) die("ind outer }");

    u32 total_names = nt + nc + nr;
    dr->n_all_names = total_names;
    dr->all_names = xmalloc((size_t)(total_names ? total_names : 1) * sizeof(u32));
    u32 ni = 0;
    for (u32 i = 0; i < nt; i++) {
      dr->all_names[ni++] = tys[i].name;
      if (tys[i].name < cap_names && !name_declared[tys[i].name]) name_declared[tys[i].name] = dr->decl_idx + 1;
      u32v_push(&tmp_roots, tys[i].type);
    }
    for (u32 i = 0; i < nc; i++) {
      dr->all_names[ni++] = cts[i].name;
      if (cts[i].name < cap_names && !name_declared[cts[i].name]) name_declared[cts[i].name] = dr->decl_idx + 1;
      u32v_push(&tmp_roots, cts[i].type);
    }
    for (u32 i = 0; i < nr; i++) {
      dr->all_names[ni++] = rcs[i].name;
      if (rcs[i].name < cap_names && !name_declared[rcs[i].name]) name_declared[rcs[i].name] = dr->decl_idx + 1;
      u32v_push(&tmp_roots, rcs[i].type);
      for (u32 k = 0; k < rcs[i].n_rules; k++) u32v_push(&tmp_roots, rcs[i].rules[k].rhs);
    }
    format_dotted_name(nt ? tys[0].name : 0, &tmp_s2);
    dr->primary_name = strdup((const char *)tmp_s2.buf);

    sha_t s;
    sha_init(&s);
    sha_put(&s, (const u8 *)"LKP1", 4);
    sha_byte(&s, 5);
    sha_u32(&s, nt);
    sha_u32(&s, nc);
    sha_u32(&s, nr);
    for (u32 i = 0; i < nt; i++) {
      pin_name(&s, tys[i].name);
      pin_nlist(&s, &tys[i].lps);
      sha_put(&s, expr_dig + (size_t)tys[i].type * 32, 32);
      sha_u32(&s, tys[i].numParams);
      sha_u32(&s, tys[i].numIndices);
      pin_nlist(&s, &tys[i].all);
      pin_nlist(&s, &tys[i].ctors);
      sha_u32(&s, tys[i].numNested);
      sha_byte(&s, tys[i].flags);
      free(tys[i].lps.v); free(tys[i].all.v); free(tys[i].ctors.v);
    }
    for (u32 i = 0; i < nc; i++) {
      pin_name(&s, cts[i].name);
      pin_nlist(&s, &cts[i].lps);
      sha_put(&s, expr_dig + (size_t)cts[i].type * 32, 32);
      pin_name(&s, cts[i].induct);
      sha_u32(&s, cts[i].cidx);
      sha_u32(&s, cts[i].numParams);
      sha_u32(&s, cts[i].numFields);
      sha_byte(&s, cts[i].isUnsafe);
      free(cts[i].lps.v);
    }
    for (u32 i = 0; i < nr; i++) {
      pin_name(&s, rcs[i].name);
      pin_nlist(&s, &rcs[i].lps);
      sha_put(&s, expr_dig + (size_t)rcs[i].type * 32, 32);
      pin_nlist(&s, &rcs[i].all);
      sha_u32(&s, rcs[i].numParams);
      sha_u32(&s, rcs[i].numIndices);
      sha_u32(&s, rcs[i].numMotives);
      sha_u32(&s, rcs[i].numMinors);
      sha_u32(&s, rcs[i].n_rules);
      for (u32 k = 0; k < rcs[i].n_rules; k++) {
        pin_name(&s, rcs[i].rules[k].ctor);
        sha_u32(&s, rcs[i].rules[k].nfields);
        sha_put(&s, expr_dig + (size_t)rcs[i].rules[k].rhs * 32, 32);
      }
      sha_byte(&s, rcs[i].flags);
      free(rcs[i].lps.v); free(rcs[i].all.v); free(rcs[i].rules);
    }
    free(tys); free(cts); free(rcs);
    finalize_decl_pin(dr, &s, &tmp_roots);
  } else {
    die("unknown top-level record");
  }
}

/* ------------------------------------------------------------------ Merkle tree */

static int cmp_decl_order(const void *a, const void *b) {
  u32 ia = *(const u32 *)a, ib = *(const u32 *)b;
  int c = strcmp(decls[ia].primary_name, decls[ib].primary_name);
  if (c != 0) return c;
  return ia < ib ? -1 : ia > ib ? 1 : 0;
}

static void merkle_leaf(const char *name, const u8 pin[32], u8 out[32]) {
  sha_t s;
  sha_init(&s);
  sha_put(&s, (const u8 *)"\x00MLK1", 5);
  sha_put(&s, (const u8 *)name, strlen(name));
  sha_byte(&s, 0);
  sha_put(&s, pin, 32);
  sha_done_bytes(&s, out);
}

static void merkle_node(const u8 left[32], const u8 right[32], u8 out[32]) {
  sha_t s;
  sha_init(&s);
  sha_put(&s, (const u8 *)"\x01MLK1", 5);
  sha_put(&s, left, 32);
  sha_put(&s, right, 32);
  sha_done_bytes(&s, out);
}

static const char *KIND_STR[6] = {"axiom", "def", "thm", "opaque", "quot", "inductive"};

int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: %s EXPORT.ndjson OUT_DIR\n", argv[0]);
    return 2;
  }
  const char *src_path = argv[1];
  const char *out_dir = argv[2];
  mkdir(out_dir, 0755);

  char path[1024];
  snprintf(path, sizeof path, "%s/name_offs.bin", out_dir);  open_offw(&f_noffs, path);
  snprintf(path, sizeof path, "%s/level_offs.bin", out_dir); open_offw(&f_loffs, path);
  snprintf(path, sizeof path, "%s/expr_offs.bin", out_dir);  open_offw(&f_eoffs, path);
  snprintf(path, sizeof path, "%s/decl_offs.bin", out_dir);  open_offw(&f_doffs, path);

  /* Initialize name 0 (anonymous) and level 0 (zero) */
  ensure_name(0);
  ensure_level(0);
  {
    sha_t s;
    sha_init(&s);
    sha_put(&s, (const u8 *)"L\x00", 2);
    sha_done_bytes(&s, level_dig);
  }
  write_off_at(&f_noffs, 0, 0);
  write_off_at(&f_loffs, 0, 0);

  FILE *in = fopen(src_path, "rb");
  if (!in) die("cannot open export");
  static char io_buf[1 << 20];
  setvbuf(in, io_buf, _IOFBF, sizeof io_buf);

  sha_t file_sha;
  sha_init(&file_sha);

  char *line = NULL;
  size_t line_cap = 0;
  ssize_t rlen;
  u64 file_off = 0;
  u64 line_count = 0;
  int got_meta = 0;

  while ((rlen = getline(&line, &line_cap, in)) >= 0) {
    sha_put(&file_sha, (const u8 *)line, (size_t)rlen);
    u64 cur_off = file_off;
    file_off += (u64)rlen;
    line_count++;

    jp_t j = {line, line + rlen};
    j_ws(&j);
    if (j.p >= j.end) continue;
    if (!j_expect(&j, '{')) die("line does not start with {");
    const char *after_brace = j.p;
    j_str(&j, &tmp_k);

    if (key_eq(&tmp_k, "meta")) {
      snprintf(path, sizeof path, "%s/meta.json", out_dir);
      FILE *fm = fopen(path, "wb");
      if (!fm) die("cannot open meta.json");
      fwrite(line, 1, (size_t)rlen, fm);
      fclose(fm);
      got_meta = 1;
    } else if (key_eq(&tmp_k, "in") || key_eq(&tmp_k, "str") || key_eq(&tmp_k, "num")) {
      j.p = after_brace;
      handle_name(&j, cur_off);
    } else if (key_eq(&tmp_k, "il") || key_eq(&tmp_k, "succ") || key_eq(&tmp_k, "max") ||
               key_eq(&tmp_k, "imax") || key_eq(&tmp_k, "param")) {
      j.p = after_brace;
      handle_level(&j, cur_off);
    } else if (key_eq(&tmp_k, "ie") || key_eq(&tmp_k, "bvar") || key_eq(&tmp_k, "sort") ||
               key_eq(&tmp_k, "const") || key_eq(&tmp_k, "app") || key_eq(&tmp_k, "lam") ||
               key_eq(&tmp_k, "forallE") || key_eq(&tmp_k, "letE") || key_eq(&tmp_k, "natVal") ||
               key_eq(&tmp_k, "strVal") || key_eq(&tmp_k, "mdata") || key_eq(&tmp_k, "proj")) {
      j.p = after_brace;
      handle_expr(&j, cur_off);
    } else {
      if (!j_expect(&j, ':')) die("decl top :");
      bytes_t dk = {NULL, 0, 0};
      b_push(&dk, tmp_k.buf, tmp_k.len);
      handle_decl(&j, &dk, cur_off);
      free(dk.buf);
    }
    if ((line_count % 5000000ull) == 0) {
      fprintf(stderr, "mlib_index: %lluM lines, %u names, %u levels, %u exprs, %u decls (%.2f GB)\n",
              (unsigned long long)(line_count / 1000000ull), n_names, n_levels, n_exprs, n_decls,
              (double)file_off / (1024.0 * 1024.0 * 1024.0));
    }
  }
  free(line);
  fclose(in);
  fclose(f_noffs.f);
  fclose(f_loffs.f);
  fclose(f_eoffs.f);
  fclose(f_doffs.f);
  if (!got_meta) die("no meta record found");

  u8 export_sha[32];
  sha_done_bytes(&file_sha, export_sha);
  char export_sha_hex[65];
  hex_encode(export_sha, export_sha_hex);

  /* Free huge expr arrays before Merkle + TSV output */
  free(expr_dig); free(expr_ck); free(expr_c0); free(expr_c1); free(expr_c2); free(expr_stamp);
  free(level_dig); free(dfs_stk);

  /* Sort declaration indices canonically by (primary_name, decl_idx) for Pin-Merkle tree */
  u32 *order = xmalloc((size_t)(n_decls ? n_decls : 1) * sizeof(u32));
  for (u32 i = 0; i < n_decls; i++) order[i] = i;
  qsort(order, n_decls, sizeof(u32), cmp_decl_order);

  /* Write decls.tsv */
  snprintf(path, sizeof path, "%s/decls.tsv", out_dir);
  FILE *ftsv = fopen(path, "wb");
  if (!ftsv) die("cannot open decls.tsv");
  setvbuf(ftsv, io_buf, _IOFBF, sizeof io_buf);
  u64 total_consts = 0;
  for (u32 leaf = 0; leaf < n_decls; leaf++) {
    const decl_rec_t *dr = &decls[order[leaf]];
    char phex[65];
    hex_encode(dr->pin, phex);
    fprintf(ftsv, "%u\t%u\t%s\t%s\t%s\t", leaf, dr->decl_idx, KIND_STR[dr->kind], dr->primary_name, phex);
    for (u32 i = 0; i < dr->n_all_names; i++) {
      if (i) fputc(',', ftsv);
      format_dotted_name(dr->all_names[i], &tmp_s2);
      fputs((const char *)tmp_s2.buf, ftsv);
    }
    total_consts += dr->n_all_names;
    fputc('\t', ftsv);
    for (u32 i = 0; i < dr->n_deps; i++) {
      if (i) fputc(',', ftsv);
      fprintf(ftsv, "%u", dr->deps[i]);
    }
    fputc('\n', ftsv);
  }
  fclose(ftsv);

  /* Build binary Pin-Merkle tree */
  u32 lvl_sizes[64];
  u8 *lvl_data[64];
  u32 n_lvls = 0;
  u8 merkle_root[32];
  memset(merkle_root, 0, 32);

  if (n_decls > 0) {
    u32 cur_n = n_decls;
    u8 *cur = xmalloc((size_t)cur_n * 32);
    for (u32 i = 0; i < cur_n; i++) {
      const decl_rec_t *dr = &decls[order[i]];
      merkle_leaf(dr->primary_name, dr->pin, cur + (size_t)i * 32);
    }
    lvl_sizes[n_lvls] = cur_n;
    lvl_data[n_lvls] = cur;
    n_lvls++;

    while (cur_n > 1) {
      u32 nxt_n = (cur_n + 1) / 2;
      u8 *nxt = xmalloc((size_t)nxt_n * 32);
      for (u32 i = 0; i < nxt_n; i++) {
        const u8 *L = cur + (size_t)(2 * i) * 32;
        const u8 *R = (2 * i + 1 < cur_n) ? cur + (size_t)(2 * i + 1) * 32 : L;
        merkle_node(L, R, nxt + (size_t)i * 32);
      }
      cur = nxt;
      cur_n = nxt_n;
      lvl_sizes[n_lvls] = cur_n;
      lvl_data[n_lvls] = cur;
      n_lvls++;
    }
    memcpy(merkle_root, cur, 32);
  }

  snprintf(path, sizeof path, "%s/merkle_tree.bin", out_dir);
  FILE *fmkt = fopen(path, "wb");
  if (!fmkt) die("cannot open merkle_tree.bin");
  fwrite("MKT1", 1, 4, fmkt);
  fwrite(&n_decls, sizeof(u32), 1, fmkt);
  fwrite(&n_lvls, sizeof(u32), 1, fmkt);
  fwrite(lvl_sizes, sizeof(u32), n_lvls, fmkt);
  for (u32 l = 0; l < n_lvls; l++) {
    fwrite(lvl_data[l], 32, lvl_sizes[l], fmkt);
    free(lvl_data[l]);
  }
  fclose(fmkt);

  char merkle_hex[65];
  hex_encode(merkle_root, merkle_hex);

  snprintf(path, sizeof path, "%s/index_stats.json", out_dir);
  FILE *fst = fopen(path, "wb");
  if (!fst) die("cannot open index_stats.json");
  fprintf(fst,
          "{\n"
          "  \"export_bytes\": %llu,\n"
          "  \"export_lines\": %llu,\n"
          "  \"name_count\": %u,\n"
          "  \"level_count\": %u,\n"
          "  \"expr_count\": %u,\n"
          "  \"decl_count\": %u,\n"
          "  \"const_count\": %llu,\n"
          "  \"merkle_levels\": %u,\n"
          "  \"export_sha256\": \"%s\",\n"
          "  \"merkle_root\": \"%s\"\n"
          "}\n",
          (unsigned long long)file_off, (unsigned long long)line_count,
          n_names, n_levels, n_exprs, n_decls, (unsigned long long)total_consts,
          n_lvls, export_sha_hex, merkle_hex);
  fclose(fst);

  fprintf(stderr, "mlib_index: DONE decls=%u consts=%llu exprs=%u bytes=%llu sha256=%s merkle=%s\n",
          n_decls, (unsigned long long)total_consts, n_exprs, (unsigned long long)file_off,
          export_sha_hex, merkle_hex);
  return 0;
}
