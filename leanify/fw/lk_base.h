/* lk_base.h: internal definitions of the Leanify/1 kernel. lk.c includes this and every lk_*.inc
 * part as one translation unit, so the whole kernel is static functions over one state block. */
#ifndef LK_BASE_H
#define LK_BASE_H
#include "lk.h"

typedef uint8_t u8;
typedef uint32_t u32;
typedef int32_t i32;
typedef uint64_t u64;

#define NONE 0xFFFFFFFFu
#define ABIT 0x80000000u /* a list/record ref into working memory (else: byte offset into the LKB blob) */
#define LKB_MAGIC 0x31424B4Cu
#define LKB_VERSION 2u
#define LBR_MAX 0x7FFFFFu
/* capacities; a build for a small machine (main_rv.c) overrides them with -D, and a file that
 * needs more is refused (reject "resource", or malformed for MAXT/MAXC at load) */
#ifndef AUXN
#define AUXN 16384u /* fresh names (nested-inductive auxiliaries) per declaration */
#endif
#ifndef UNDO_CAP
#define UNDO_CAP 65536u /* environment updates of one declaration */
#endif
#ifndef MAXT
#define MAXT 256u /* types in one inductive block, auxiliaries included */
#endif
#ifndef MAXC
#define MAXC 4096u /* constructors in one block, auxiliaries included */
#endif
#ifndef MAXIX
#define MAXIX 4096u /* nested occurrences in one block */
#endif
#define PERS0 8u /* persistent constant words at the start of working memory */

/* expression kinds (word 0 bits 0..3) */
enum { BVAR, SORT, CONST, APP, LAM, PI, LET, LITNAT, LITSTR, MDATA, PROJ, FVAR };
/* level kinds */
enum { L_ZERO, L_SUCC, L_MAX, L_IMAX, L_PARAM };
/* declaration record kinds */
enum { D_AXIOM, D_DEF, D_THM, D_OPAQUE, D_QUOT, D_IND };
/* environment constant kinds */
enum { K_NONE, K_AXIOM, K_DEF, K_THM, K_OPAQUE, K_QUOT, K_IND, K_CTOR, K_REC };
enum { SAFE, UNSAFE, PARTIAL };
/* lossy caches */
enum { C_INFC, C_INFI, C_WHNF, C_WHNFC, C_EQ, C_FAIL, C_CONGR, C_ALPHA, NCACHE };

/* environment entry: ENVW words per name id
 *   [0] kind | flags   [1] record ref   [2] 1 + the file record that declares the name (the loader's
 *   pre-index; 0: none)   [3] 1 + index of the declaring record once added (0: none)
 *   [4] recursor: major inductive name   [5] pin digest ref (persistent) or 0 */
#define ENVW 6u
#define F_UNSAFE 0x100u
#define F_PARTIAL 0x200u
#define F_PIN_OK 0x400u
#define F_PIN_DONE 0x800u

enum {
  B_Nat, B_Nat_zero, B_Nat_succ, B_Nat_add, B_Nat_sub, B_Nat_mul, B_Nat_div, B_Nat_mod, B_Nat_gcd,
  B_Nat_beq, B_Nat_ble, B_Nat_land, B_Nat_lor, B_Nat_xor, B_Nat_shiftLeft, B_Nat_shiftRight, B_Nat_pow,
  B_Bool, B_Bool_true, B_Bool_false, B_String, B_String_ofList, B_Char, B_Char_ofNat, B_List, B_List_nil,
  B_List_cons, B_Eq, B_Eq_refl, B_Quot, B_Quot_mk, B_Quot_lift, B_Quot_ind, B_eagerReduce, NB
};

typedef struct {
  /* the LKB file */
  const u32 *f;
  u32 fw;
  u32 nN, nL, nE, nD;
  const u32 *fn, *fl, *fe, *fd, *fb;
  u32 fbw;
  /* working memory */
  u32 *m;
  u32 mw;
  u32 *env;
  u32 *axs; /* axiom bitsets: axw words per name id */
  u32 nax, axw;
  u32 *axlist; /* axiom names by ordinal */
  u32 *dstat;  /* per declaration record: 0 todo, 1 accepted, 2 rejected */
  u32 *undo;
  u32 nundo;
  u32 *nht;
  u32 nhmask;
  u32 *stamp;
  u32 stampv;
  u32 *cache;
  u32 cmask;
  u32 *ehc;
  u32 ehmask;
  u32 *lhc;
  u32 lhmask;
  u32 *lshc;
  u32 lsmask;
  u32 *memo;
  u32 memask;
  /* pins (lk_pin.inc): SHA-256 digests of levels, expressions and records, with done bits */
  u32 *pld, *pls, *ped, *pes, *prd, *prs, *prd_mark;
  int pins_on;
  /* per-declaration arena */
  u32 *ae;
  u32 aen, aecap;
  u32 *al;
  u32 aln, alcap;
  u32 *an;
  u32 ann;
  u32 *ab;
  u32 abn, abcap;
  u32 *stk;
  u32 sp, stkcap;
  u32 *stk2;
  u32 sp2, stk2cap;
  /* checker state */
  u32 gen, epoch, fvser;
  u32 cur_lps;
  int safety, eager;
  u64 fuel, steps;
  const char *rej;
  u32 rej_at;
  void *jb[5];
  u32 B[NB];
  u32 flags;
  u32 cur_decl;
  u32 nil;  /* the empty list, also the natural number 0 */
  u32 lz;   /* the list [zero] */
  u32 one;  /* the natural number 1 */
  u32 *axo; /* per declaration record: axiom ordinal, or NONE */
} KS;

static KS K;

/* ------------------------------------------------------------------ accessors */

static inline const u32 *E(u32 e) { return e < K.nE ? K.fe + 6 * e : K.ae + 6 * (e - K.nE); }
static inline u32 ek(u32 e) { return E(e)[0] & 15u; }
static inline u32 lbr(u32 e) { return E(e)[0] >> 9; }
static inline u32 hasfv(u32 e) { return (E(e)[0] >> 8) & 1u; }
static inline u32 haslp(u32 e) { return (E(e)[0] >> 6) & 1u; }
static inline u32 ebi(u32 e) { return (E(e)[0] >> 4) & 3u; }
static inline u32 ehash(u32 e) { return E(e)[5]; }
static inline const u32 *Lv(u32 l) { return l < K.nL ? K.fl + 4 * l : K.al + 4 * (l - K.nL); }
static inline const u32 *Nm(u32 n) { return n < K.nN ? K.fn + 3 * n : K.an + 3 * (n - K.nN); }
static inline const u32 *LST(u32 r) { return (r & ABIT) ? K.m + (r & ~ABIT) : K.fb + (r >> 2); }
static inline u32 *ENV(u32 n) { return K.env + ENVW * n; }
static inline u32 ckind(u32 n) { return ENV(n)[0] & 0xFFu; }
static inline const u32 *crec(u32 n) { return LST(ENV(n)[1]); }

static inline u32 mix(u32 h, u32 x) {
  h ^= x;
  h *= 0x9E3779B1u;
  h ^= h >> 15;
  h *= 0x85EBCA77u;
  h ^= h >> 13;
  return h;
}

static void lk_zero(u32 *p, u32 n) {
  for (u32 i = 0; i < n; i++) p[i] = 0;
}
static void lk_fill(u32 *p, u32 n, u32 v) {
  for (u32 i = 0; i < n; i++) p[i] = v;
}

/* ------------------------------------------------------------------ failure */

__attribute__((noreturn, noinline)) static void reject(const char *rule, u32 at) {
  K.rej = rule;
  K.rej_at = at;
  __builtin_longjmp(K.jb, 1);
}

static inline void tick(void) {
  if (++K.steps > K.fuel && K.fuel) reject("fuel", NONE);
}

/* ------------------------------------------------------------------ arena */

static u32 *abal(u32 n) {
  if (n > K.abcap - K.abn) reject("resource", NONE);
  u32 *p = K.ab + K.abn;
  K.abn += n;
  return p;
}
static inline u32 aref(const u32 *p) { return ABIT | (u32)(p - K.m); }

static inline void spush(u32 x) {
  if (K.sp >= K.stkcap) reject("resource", NONE);
  K.stk[K.sp++] = x;
}
static inline void spush2(u32 x) {
  if (K.sp2 >= K.stk2cap) reject("resource", NONE);
  K.stk2[K.sp2++] = x;
}

/* ------------------------------------------------------------------ caches */

static inline u32 *cslot(u32 c, u32 a, u32 b) {
  u32 h = mix(mix(a, b), c * 0x632BE5ABu + 1u);
  return K.cache + ((c * (K.cmask + 1u) + (h & K.cmask)) << 2);
}
static inline int cget(u32 c, u32 a, u32 b, u32 *v) {
  u32 *s = cslot(c, a, b);
  if (s[0] == K.gen && s[1] == a && s[2] == b) {
    if (v) *v = s[3];
    return 1;
  }
  return 0;
}
static inline void cput(u32 c, u32 a, u32 b, u32 v) {
  u32 *s = cslot(c, a, b);
  s[0] = K.gen;
  s[1] = a;
  s[2] = b;
  s[3] = v;
}

/* traversal memo: entries are tagged with the epoch of the traversal that wrote them */
static u32 new_epoch(void) {
  if (++K.epoch == 0) {
    lk_zero(K.memo, (K.memask + 1u) << 2);
    K.epoch = 1;
  }
  return K.epoch;
}
static inline u32 *mslot(u32 e, u32 off) { return K.memo + ((mix(e ^ 0xA5A5A5A5u, off) & K.memask) << 2); }
static inline int mget(u32 ep, u32 e, u32 off, u32 *r) {
  u32 *s = mslot(e, off);
  if (s[0] == ep && s[1] == e && s[2] == off) {
    *r = s[3];
    return 1;
  }
  return 0;
}
static inline void mput(u32 ep, u32 e, u32 off, u32 r) {
  u32 *s = mslot(e, off);
  s[0] = ep;
  s[1] = e;
  s[2] = off;
  s[3] = r;
}

/* ------------------------------------------------------------------ output */

static void out_s(const char *s) {
  while (*s) lk_putc(*s++);
}
static void out_u(u32 v) {
  char b[12];
  int i = 0;
  do {
    b[i++] = (char)('0' + v % 10u);
    v /= 10u;
  } while (v);
  while (i) lk_putc(b[--i]);
}
static void out_hex(u32 v, int digits) {
  for (int i = digits - 1; i >= 0; i--) lk_putc("0123456789abcdef"[(v >> (4 * i)) & 15u]);
}

/* ------------------------------------------------------------------ prototypes */

static u32 infer(u32 e, int chk);
static u32 whnf(u32 e);
static u32 whnf_core(u32 e, int cheap);
static int def_eq(u32 a, u32 b);
static int alpha_eq(u32 a, u32 b);
static void put_name(u32 n);
static u32 dname(u32 d);
static void put_axset(u32 d);
static void new_gen(void);

#endif
