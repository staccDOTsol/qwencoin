/* lk_elab.inc: §4 pinned surface fragment elaborator (elab_step).
 *
 * Implements:
 *   1. Recursive-descent parser for the pinned Lean 4 surface fragment
 *      (fun, forall/∀, let, ->/→, =, @Const.{...}, Const, implicit/explicit binders,
 *       Prop, Type, Sort, nat_lit/Nat, String, _, .proj, type ascription (e : T)).
 *   2. Name resolution against local context and kernel environment K.env.
 *   3. Fuel-bounded unification for implicit arguments and holes (_) using FVAR metavariables.
 *   4. Universe constraint unification using L_PARAM metavariables + fixpoint solver.
 *   5. Full kernel type-check (infer(term, 1) + def_eq against optional expected type).
 *
 * All scratch tables are allocated from K.ab (working memory), adding zero bytes to .bss. */

#define ELAB_MV_BASE 0x10000000u
#define ELAB_MAX_MV 64u
#define ELAB_MAX_LMV 48u
#define ELAB_MAX_LC 64u
#define ELAB_MAX_LOC 48u
#define ELAB_MAX_UP 16u

enum {
  ETK_EOF = 0,
  ETK_LP,
  ETK_RP,
  ETK_LB,
  ETK_RB,
  ETK_COLON,
  ETK_COMMA,
  ETK_SEMI,
  ETK_AT,
  ETK_DOT,
  ETK_ARROW,
  ETK_FATARROW,
  ETK_ASSIGN,
  ETK_EQ,
  ETK_PLUS,
  ETK_UNDER,
  ETK_NAT,
  ETK_STR,
  ETK_IDENT
};

typedef struct {
  int kind;
  const u8 *ptr;
  u32 len;
} elab_tok;

typedef struct {
  const u8 *src;
  u32 len;
  u32 pos;
  elab_tok cur;
  int has_cur;

  /* expression metavariables */
  u32 mv_e[ELAB_MAX_MV];
  u32 mv_val[ELAB_MAX_MV];
  u32 mv_n;
  u32 mv_trail[128];
  u32 mv_trail_n;

  /* level metavariables */
  u32 lmv_nm[ELAB_MAX_LMV];
  u32 lmv_val[ELAB_MAX_LMV];
  u32 lmv_n;
  u32 lmv_trail[128];
  u32 lmv_trail_n;

  /* deferred level constraints */
  u32 lc_a[ELAB_MAX_LC];
  u32 lc_b[ELAB_MAX_LC];
  u32 lc_n;

  /* declared universe parameters */
  const u8 *up_ptr[ELAB_MAX_UP];
  u32 up_len[ELAB_MAX_UP];
  u32 up_nm[ELAB_MAX_UP];
  u32 up_n;

  /* local variable context */
  const u8 *loc_ptr[ELAB_MAX_LOC];
  u32 loc_len[ELAB_MAX_LOC];
  u32 loc_fv[ELAB_MAX_LOC];
  u32 loc_n;

  u64 unify_fuel;
  u64 unify_steps;
} elab_ctx;

static elab_ctx *EC;

static void elab_tick(void) {
  if (++EC->unify_steps > EC->unify_fuel && EC->unify_fuel) reject("elab_fuel", NONE);
  tick();
}

static int str_eq_c(const u8 *p, u32 n, const char *s) {
  u32 i = 0;
  while (i < n && s[i]) {
    if (p[i] != (u8)s[i]) return 0;
    i++;
  }
  return i == n && s[i] == 0;
}

static int str_eq_bb(const u8 *a, u32 al, const u8 *b, u32 bl) {
  if (al != bl) return 0;
  for (u32 i = 0; i < al; i++)
    if (a[i] != b[i]) return 0;
  return 1;
}

static int is_ident_start(u8 c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c >= 0x80;
}

static int is_ident_cont(u8 c) {
  return is_ident_start(c) || (c >= '0' && c <= '9') || c == '\'' || c == '?' || c == '!' || c >= 0x80;
}

/* Create a string-named aux name in K.an (for universe params not already in the LKB). */
static u32 elab_mk_str_name(const u8 *s, u32 len) {
  u32 ex = name_find(0, (const char *)s, len);
  if (ex != NONE) return ex;
  if (K.ann >= AUXN) reject("resource", NONE);
  u32 nw = (len + 3u) / 4u;
  u32 *sb = abal(1 + nw);
  sb[0] = len;
  for (u32 i = 0; i < nw; i++) sb[1 + i] = 0;
  u8 *dst = (u8 *)(sb + 1);
  for (u32 i = 0; i < len; i++) dst[i] = s[i];
  u32 *N = K.an + 3 * K.ann;
  N[0] = 1;
  N[1] = 0;
  N[2] = aref(sb);
  return K.nN + K.ann++;
}

/* ------------------------------------------------------------------ tokenizer */

static void etok_skip(void) {
  while (EC->pos < EC->len) {
    u8 c = EC->src[EC->pos];
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
      EC->pos++;
    } else if (c == '-' && EC->pos + 1 < EC->len && EC->src[EC->pos + 1] == '-') {
      EC->pos += 2;
      while (EC->pos < EC->len && EC->src[EC->pos] != '\n') EC->pos++;
    } else {
      break;
    }
  }
}

static elab_tok etok_scan(void) {
  etok_skip();
  elab_tok t;
  t.ptr = EC->src + EC->pos;
  t.len = 0;
  if (EC->pos >= EC->len) {
    t.kind = ETK_EOF;
    return t;
  }
  u8 c = EC->src[EC->pos];
  /* UTF-8 arrows / forall: → (E2 86 92), ∀ (E2 88 80) */
  if (c == 0xE2 && EC->pos + 2 < EC->len) {
    if (EC->src[EC->pos + 1] == 0x86 && EC->src[EC->pos + 2] == 0x92) {
      EC->pos += 3;
      t.kind = ETK_ARROW;
      t.len = 3;
      return t;
    }
    if (EC->src[EC->pos + 1] == 0x88 && EC->src[EC->pos + 2] == 0x80) {
      EC->pos += 3;
      t.kind = ETK_IDENT;
      t.len = 3;
      return t;
    }
  }
  if (c == '-' && EC->pos + 1 < EC->len && EC->src[EC->pos + 1] == '>') {
    EC->pos += 2;
    t.kind = ETK_ARROW;
    t.len = 2;
    return t;
  }
  if (c == '=' && EC->pos + 1 < EC->len && EC->src[EC->pos + 1] == '>') {
    EC->pos += 2;
    t.kind = ETK_FATARROW;
    t.len = 2;
    return t;
  }
  if (c == ':' && EC->pos + 1 < EC->len && EC->src[EC->pos + 1] == '=') {
    EC->pos += 2;
    t.kind = ETK_ASSIGN;
    t.len = 2;
    return t;
  }
  switch (c) {
  case '(': EC->pos++; t.kind = ETK_LP; t.len = 1; return t;
  case ')': EC->pos++; t.kind = ETK_RP; t.len = 1; return t;
  case '{': EC->pos++; t.kind = ETK_LB; t.len = 1; return t;
  case '}': EC->pos++; t.kind = ETK_RB; t.len = 1; return t;
  case ':': EC->pos++; t.kind = ETK_COLON; t.len = 1; return t;
  case ',': EC->pos++; t.kind = ETK_COMMA; t.len = 1; return t;
  case ';': EC->pos++; t.kind = ETK_SEMI; t.len = 1; return t;
  case '@': EC->pos++; t.kind = ETK_AT; t.len = 1; return t;
  case '.': EC->pos++; t.kind = ETK_DOT; t.len = 1; return t;
  case '=': EC->pos++; t.kind = ETK_EQ; t.len = 1; return t;
  case '+': EC->pos++; t.kind = ETK_PLUS; t.len = 1; return t;
  default: break;
  }
  if (c == '"') {
    EC->pos++;
    t.ptr = EC->src + EC->pos;
    while (EC->pos < EC->len && EC->src[EC->pos] != '"') {
      if (EC->src[EC->pos] == '\\' && EC->pos + 1 < EC->len) EC->pos += 2;
      else EC->pos++;
    }
    if (EC->pos >= EC->len) reject("elab_unterminated_str", NONE);
    t.len = (u32)(EC->src + EC->pos - t.ptr);
    EC->pos++;
    t.kind = ETK_STR;
    return t;
  }
  if (c >= '0' && c <= '9') {
    while (EC->pos < EC->len && EC->src[EC->pos] >= '0' && EC->src[EC->pos] <= '9') EC->pos++;
    t.len = (u32)(EC->src + EC->pos - t.ptr);
    t.kind = ETK_NAT;
    return t;
  }
  if (is_ident_start(c)) {
    EC->pos++;
    while (EC->pos < EC->len && is_ident_cont(EC->src[EC->pos])) EC->pos++;
    t.len = (u32)(EC->src + EC->pos - t.ptr);
    if (t.len == 1 && t.ptr[0] == '_') t.kind = ETK_UNDER;
    else t.kind = ETK_IDENT;
    return t;
  }
  reject("elab_bad_char", NONE);
}

static elab_tok etok_peek(void) {
  if (!EC->has_cur) {
    EC->cur = etok_scan();
    EC->has_cur = 1;
  }
  return EC->cur;
}

static elab_tok etok_next(void) {
  elab_tok t = etok_peek();
  EC->has_cur = 0;
  return t;
}

static int etok_is_kw(elab_tok t, const char *kw) {
  return t.kind == ETK_IDENT && str_eq_c(t.ptr, t.len, kw);
}

static void etok_expect(int k, const char *err) {
  if (etok_peek().kind != k) reject(err, NONE);
  etok_next();
}

/* ------------------------------------------------------------------ metavariables */

static u32 elab_fresh_lmv(void) {
  if (EC->lmv_n >= ELAB_MAX_LMV) reject("elab_lmv_cap", NONE);
  u32 id = EC->lmv_n++;
  EC->lmv_nm[id] = fresh_name();
  EC->lmv_val[id] = NONE;
  return lparam(EC->lmv_nm[id]);
}

static int elab_lmv_id(u32 l) {
  if (Lv(l)[0] != L_PARAM) return -1;
  u32 nm = Lv(l)[1];
  for (u32 i = 0; i < EC->lmv_n; i++)
    if (EC->lmv_nm[i] == nm) return (int)i;
  return -1;
}

static u32 elab_zonk_lvl(u32 l, int def_zero) {
  const u32 *L = Lv(l);
  switch (L[0]) {
  case L_ZERO: return 0;
  case L_SUCC: return lsucc(elab_zonk_lvl(L[1], def_zero));
  case L_MAX: return lmax(elab_zonk_lvl(L[1], def_zero), elab_zonk_lvl(L[2], def_zero));
  case L_IMAX: return limax(elab_zonk_lvl(L[1], def_zero), elab_zonk_lvl(L[2], def_zero));
  case L_PARAM: {
    int id = elab_lmv_id(l);
    if (id < 0) return l;
    if (EC->lmv_val[id] != NONE) return elab_zonk_lvl(EC->lmv_val[id], def_zero);
    return def_zero ? 0 : l;
  }
  default: return l;
  }
}

static int lmv_occurs(int id, u32 l) {
  const u32 *L = Lv(l);
  switch (L[0]) {
  case L_ZERO: return 0;
  case L_SUCC: return lmv_occurs(id, L[1]);
  case L_MAX:
  case L_IMAX: return lmv_occurs(id, L[1]) || lmv_occurs(id, L[2]);
  case L_PARAM: return L[1] == EC->lmv_nm[id];
  default: return 0;
  }
}

static void elab_set_mv(int id, u32 val) {
  if (EC->mv_val[id] == NONE && EC->mv_trail_n < 128u) EC->mv_trail[EC->mv_trail_n++] = (u32)id;
  EC->mv_val[id] = val;
}

static void elab_set_lmv(int id, u32 val) {
  if (EC->lmv_val[id] == NONE && EC->lmv_trail_n < 128u) EC->lmv_trail[EC->lmv_trail_n++] = (u32)id;
  EC->lmv_val[id] = val;
}

static int elab_unify_lvl_go(u32 a, u32 b, int record);

static int elab_unify_lvl_go(u32 a, u32 b, int record) {
  elab_tick();
  a = lsimp(elab_zonk_lvl(a, 0));
  b = lsimp(elab_zonk_lvl(b, 0));
  if (leqs(a, b)) return 1;
  int ia = elab_lmv_id(a), ib = elab_lmv_id(b);
  if (ia >= 0 && EC->lmv_val[ia] == NONE) {
    if (lmv_occurs(ia, b)) {
      if (record && EC->lc_n < ELAB_MAX_LC) {
        EC->lc_a[EC->lc_n] = a;
        EC->lc_b[EC->lc_n] = b;
        EC->lc_n++;
        return 1;
      }
      return 0;
    }
    elab_set_lmv(ia, b);
    return 1;
  }
  if (ib >= 0 && EC->lmv_val[ib] == NONE) {
    if (lmv_occurs(ib, a)) {
      if (record && EC->lc_n < ELAB_MAX_LC) {
        EC->lc_a[EC->lc_n] = a;
        EC->lc_b[EC->lc_n] = b;
        EC->lc_n++;
        return 1;
      }
      return 0;
    }
    elab_set_lmv(ib, a);
    return 1;
  }
  const u32 *A = Lv(a), *B = Lv(b);
  if (A[0] == L_SUCC && B[0] == L_SUCC) return elab_unify_lvl_go(A[1], B[1], record);
  if ((A[0] == L_SUCC && B[0] == L_ZERO) || (A[0] == L_ZERO && B[0] == L_SUCC)) return 0;
  if (A[0] == L_MAX && B[0] == L_MAX) {
    if (elab_unify_lvl_go(A[1], B[1], record) && elab_unify_lvl_go(A[2], B[2], record)) return 1;
  }
  if (A[0] == L_IMAX && B[0] == L_IMAX) {
    if (elab_unify_lvl_go(A[1], B[1], record) && elab_unify_lvl_go(A[2], B[2], record)) return 1;
  }
  if (A[0] == L_IMAX && B[0] == L_ZERO) {
    int ib2 = elab_lmv_id(A[2]);
    if (ib2 >= 0 && EC->lmv_val[ib2] == NONE) {
      elab_set_lmv(ib2, 0);
      return 1;
    }
  }
  if (B[0] == L_IMAX && A[0] == L_ZERO) {
    int ia2 = elab_lmv_id(B[2]);
    if (ia2 >= 0 && EC->lmv_val[ia2] == NONE) {
      elab_set_lmv(ia2, 0);
      return 1;
    }
  }
  if (record && EC->lc_n < ELAB_MAX_LC) {
    EC->lc_a[EC->lc_n] = a;
    EC->lc_b[EC->lc_n] = b;
    EC->lc_n++;
    return 1;
  }
  return leq_antisymm(a, b);
}

static int elab_solve_lcons(void) {
  for (u32 pass = 0; pass < 4; pass++) {
    int progress = 0;
    for (u32 i = 0; i < EC->lc_n; i++) {
      u32 a = lsimp(elab_zonk_lvl(EC->lc_a[i], 0));
      u32 b = lsimp(elab_zonk_lvl(EC->lc_b[i], 0));
      if (!leqs(a, b)) {
        u32 before = 0;
        for (u32 j = 0; j < EC->lmv_n; j++) if (EC->lmv_val[j] != NONE) before++;
        if (elab_unify_lvl_go(a, b, 0)) {
          u32 after = 0;
          for (u32 j = 0; j < EC->lmv_n; j++) if (EC->lmv_val[j] != NONE) after++;
          if (after > before) progress = 1;
        }
      }
    }
    if (!progress) break;
  }
  for (u32 i = 0; i < EC->lc_n; i++) {
    u32 a = lsimp(elab_zonk_lvl(EC->lc_a[i], 1));
    u32 b = lsimp(elab_zonk_lvl(EC->lc_b[i], 1));
    if (!leq_antisymm(a, b)) return 0;
  }
  return 1;
}

static u32 elab_fresh_mv(u32 ty) {
  if (EC->mv_n >= ELAB_MAX_MV) reject("elab_mv_cap", NONE);
  u32 id = EC->mv_n++;
  if (K.aen >= K.aecap) reject("resource", NONE);
  u32 ser = ELAB_MV_BASE + id;
  u32 *X = K.ae + 6 * K.aen;
  X[0] = META(FVAR, 0, 0, 0, 1, 0);
  X[1] = ser;
  X[2] = ty;
  X[3] = NONE;
  X[4] = 0;
  X[5] = mix(0x453Bu, ser);
  u32 e = K.nE + K.aen++;
  EC->mv_e[id] = e;
  EC->mv_val[id] = NONE;
  return e;
}

static int elab_mv_id(u32 e) {
  const u32 *X = E(e);
  if ((X[0] & 15u) != FVAR) return -1;
  if (X[1] < ELAB_MV_BASE || X[1] >= ELAB_MV_BASE + EC->mv_n) return -1;
  return (int)(X[1] - ELAB_MV_BASE);
}

static u32 elab_follow(u32 e) {
  for (u32 guard = 0; guard < ELAB_MAX_MV + 4; guard++) {
    int id = elab_mv_id(e);
    if (id < 0 || EC->mv_val[id] == NONE) return e;
    e = EC->mv_val[id];
  }
  return e;
}

static u32 elab_zonk_expr(u32 e, int def_zero, int *unsolved) {
  e = elab_follow(e);
  const u32 *X = E(e);
  u32 k = X[0] & 15u;
  switch (k) {
  case FVAR: {
    int id = elab_mv_id(e);
    if (id >= 0) {
      if (unsolved) *unsolved = 1;
      return e;
    }
    return e;
  }
  case SORT:
    return mk_sort(lsimp(elab_zonk_lvl(X[1], def_zero)));
  case CONST: {
    const u32 *L = LST(X[2]);
    u32 n = L[0], base = K.sp2;
    for (u32 i = 0; i < n; i++) spush2(lsimp(elab_zonk_lvl(L[1 + i], def_zero)));
    u32 r = mk_const(X[1], list_hc(n, K.stk2 + base));
    K.sp2 = base;
    return r;
  }
  case APP:
    return mk_app(elab_zonk_expr(X[1], def_zero, unsolved), elab_zonk_expr(X[2], def_zero, unsolved));
  case LAM:
  case PI:
    return mk_bind(k, X[1], (X[0] >> 4) & 3u, elab_zonk_expr(X[2], def_zero, unsolved),
                   elab_zonk_expr(X[3], def_zero, unsolved));
  case LET:
    return mk_let(X[1], elab_zonk_expr(X[2], def_zero, unsolved), elab_zonk_expr(X[3], def_zero, unsolved),
                  elab_zonk_expr(X[4], def_zero, unsolved), (X[0] >> 7) & 1u);
  case PROJ:
    return mk_proj(X[1], X[2], elab_zonk_expr(X[3], def_zero, unsolved));
  case MDATA:
    return elab_zonk_expr(X[1], def_zero, unsolved);
  default:
    return e;
  }
}

static int elab_mv_occurs(int id, u32 e) {
  e = elab_follow(e);
  const u32 *X = E(e);
  u32 k = X[0] & 15u;
  if (k == FVAR) return elab_mv_id(e) == id;
  if (k == APP) return elab_mv_occurs(id, X[1]) || elab_mv_occurs(id, X[2]);
  if (k == LAM || k == PI) return elab_mv_occurs(id, X[2]) || elab_mv_occurs(id, X[3]);
  if (k == LET) return elab_mv_occurs(id, X[2]) || elab_mv_occurs(id, X[3]) || elab_mv_occurs(id, X[4]);
  if (k == PROJ) return elab_mv_occurs(id, X[3]);
  if (k == MDATA) return elab_mv_occurs(id, X[1]);
  return 0;
}

static int elab_has_any_mv(u32 e) {
  e = elab_follow(e);
  const u32 *X = E(e);
  u32 k = X[0] & 15u;
  if (k == FVAR) return elab_mv_id(e) >= 0;
  if (k == SORT) return lhasp(X[1]);
  if (k == CONST) return haslp(e);
  if (k == APP) return elab_has_any_mv(X[1]) || elab_has_any_mv(X[2]);
  if (k == LAM || k == PI) return elab_has_any_mv(X[2]) || elab_has_any_mv(X[3]);
  if (k == LET) return elab_has_any_mv(X[2]) || elab_has_any_mv(X[3]) || elab_has_any_mv(X[4]);
  if (k == PROJ) return elab_has_any_mv(X[3]);
  if (k == MDATA) return elab_has_any_mv(X[1]);
  return 0;
}

static u32 elab_whnf(u32 e) {
  for (u32 step = 0; step < 64; step++) {
    e = elab_follow(e);
    u32 w = whnf_core(e, 1);
    if (w != e) {
      e = w;
      continue;
    }
    /* Unfold reducible defs if head is a def (not opaque/thm) */
    u32 f = app_fn(e);
    if (ek(f) == CONST && ckind(E(f)[1]) == K_DEF) {
      u32 u = unfold_def(e);
      if (u != NONE) {
        e = u;
        continue;
      }
    }
    break;
  }
  return elab_follow(e);
}

/* Fuel-bounded first-order + whnf unification */
static int elab_unify(u32 a, u32 b) {
  elab_tick();
  a = elab_follow(a);
  b = elab_follow(b);
  if (a == b || alpha_eq(a, b)) return 1;

  int ia = elab_mv_id(a), ib = elab_mv_id(b);
  if (ia >= 0) {
    if (elab_mv_occurs(ia, b)) return 0;
    elab_set_mv(ia, b);
    if (!lbr(b)) {
      u32 mty = E(a)[2];
      if (!elab_unify(mty, infer(b, 0))) {
        EC->mv_val[ia] = NONE;
        return 0;
      }
    }
    return 1;
  }
  if (ib >= 0) {
    if (elab_mv_occurs(ib, a)) return 0;
    elab_set_mv(ib, a);
    if (!lbr(a)) {
      u32 mty = E(b)[2];
      if (!elab_unify(mty, infer(a, 0))) {
        EC->mv_val[ib] = NONE;
        return 0;
      }
    }
    return 1;
  }

  /* Structural pass BEFORE unfolding defs */
  u32 ka = ek(a), kb = ek(b);
  if (ka == SORT && kb == SORT) return elab_unify_lvl_go(E(a)[1], E(b)[1], 1);
  if (ka == CONST && kb == CONST && E(a)[1] == E(b)[1] && E(a)[3] == E(b)[3]) {
    const u32 *LA = LST(E(a)[2]), *LB = LST(E(b)[2]);
    for (u32 i = 0; i < LA[0]; i++)
      if (!elab_unify_lvl_go(LA[1 + i], LB[1 + i], 1)) return 0;
    return 1;
  }
  if (ka == APP && kb == APP && app_nargs(a) == app_nargs(b)) {
    u32 base = K.sp;
    u32 fa = elab_follow(push_args(a)), na = K.sp - base;
    u32 fb = elab_follow(push_args(b));
    int same_head = (ek(fa) == CONST && ek(fb) == CONST && E(fa)[1] == E(fb)[1]) ||
                    (ek(fa) == FVAR && ek(fb) == FVAR && fa == fb);
    if (same_head) {
      int ok = elab_unify(fa, fb);
      for (u32 i = 0; i < na && ok; i++) ok = elab_unify(K.stk[base + i], K.stk[base + na + i]);
      K.sp = base;
      if (ok) return 1;
    } else {
      K.sp = base;
    }
  }
  if ((ka == PI && kb == PI) || (ka == LAM && kb == LAM)) {
    if (elab_unify(E(a)[2], E(b)[2])) {
      u32 fv = mk_fvar(0, 0, elab_zonk_expr(E(a)[2], 0, 0), NONE);
      if (elab_unify(inst1(E(a)[3], fv), inst1(E(b)[3], fv))) return 1;
    }
  }
  if (ka == PROJ && kb == PROJ && E(a)[1] == E(b)[1] && E(a)[2] == E(b)[2]) {
    if (elab_unify(E(a)[3], E(b)[3])) return 1;
  }

  /* Try whnf reduction */
  u32 wa = elab_whnf(a), wb = elab_whnf(b);
  if (wa != a || wb != b) return elab_unify(wa, wb);

  /* Nat literal vs Nat.zero / Nat.succ */
  if (nat_ok()) {
    if (is_nat_zero(a) && is_nat_zero(b)) return 1;
    u32 pa = pred_of_succ(a), pb = pred_of_succ(b);
    if (pa != NONE && pb != NONE) return elab_unify(pa, pb);
  }

  /* Fallback to kernel def_eq when no metavariables are involved */
  if (!elab_has_any_mv(a) && !elab_has_any_mv(b)) {
    return def_eq(a, b);
  }
  return 0;
}

/* ------------------------------------------------------------------ parser & elaborator */

static u32 elab_parse_level(void);
static u32 elab_parse_level_atom(void);
static u32 elab_parse_expr(u32 exp_ty);

static u32 elab_parse_u32(elab_tok t) {
  u32 v = 0;
  for (u32 i = 0; i < t.len; i++) v = v * 10u + (u32)(t.ptr[i] - '0');
  return v;
}

static u32 elab_parse_level_atom(void) {
  elab_tok t = etok_peek();
  if (t.kind == ETK_LP) {
    etok_next();
    u32 l = elab_parse_level();
    etok_expect(ETK_RP, "elab_rp_lvl");
    return l;
  }
  if (t.kind == ETK_NAT) {
    etok_next();
    u32 n = elab_parse_u32(t), l = 0;
    for (u32 i = 0; i < n; i++) l = lsucc(l);
    return l;
  }
  if (t.kind == ETK_IDENT) {
    etok_next();
    for (u32 i = 0; i < EC->up_n; i++)
      if (str_eq_bb(EC->up_ptr[i], EC->up_len[i], t.ptr, t.len)) return lparam(EC->up_nm[i]);
    /* Auto-register universe parameter if named in explicit .{u} */
    if (EC->up_n < ELAB_MAX_UP) {
      u32 nm = elab_mk_str_name(t.ptr, t.len);
      EC->up_ptr[EC->up_n] = t.ptr;
      EC->up_len[EC->up_n] = t.len;
      EC->up_nm[EC->up_n] = nm;
      EC->up_n++;
      return lparam(nm);
    }
    reject("elab_unknown_univ", NONE);
  }
  reject("elab_bad_lvl", NONE);
}

static u32 elab_parse_level(void) {
  elab_tok t = etok_peek();
  u32 l;
  if (etok_is_kw(t, "max")) {
    etok_next();
    u32 a = elab_parse_level_atom();
    u32 b = elab_parse_level_atom();
    l = lmax(a, b);
  } else if (etok_is_kw(t, "imax")) {
    etok_next();
    u32 a = elab_parse_level_atom();
    u32 b = elab_parse_level_atom();
    l = limax(a, b);
  } else {
    l = elab_parse_level_atom();
  }
  while (etok_peek().kind == ETK_PLUS) {
    etok_next();
    elab_tok n = etok_peek();
    if (n.kind != ETK_NAT) reject("elab_lvl_plus", NONE);
    etok_next();
    u32 k = elab_parse_u32(n);
    for (u32 i = 0; i < k; i++) l = lsucc(l);
  }
  return l;
}

/* Parse a dotted name starting from already-consumed first segment (ptr, len). */
static u32 elab_resolve_dotted(const u8 *p0, u32 l0) {
  u32 n = name_find(0, (const char *)p0, l0);
  while (etok_peek().kind == ETK_DOT) {
    /* Lookahead: is next token an identifier or nat (for numeric name component, not .1 proj)? */
    u32 save_pos = EC->pos;
    elab_tok save_cur = EC->cur;
    int save_has = EC->has_cur;
    etok_next(); /* consume '.' */
    elab_tok nx = etok_peek();
    if (nx.kind == ETK_IDENT) {
      etok_next();
      if (n != NONE) n = name_find(n, (const char *)nx.ptr, nx.len);
    } else if (nx.kind == ETK_NAT && n != NONE) {
      /* Could be numeric name component (like _private...0.foo) OR projection (.1).
       * Only treat as name component if name_find_num finds it! */
      u32 v = elab_parse_u32(nx);
      u32 cand = name_find_num(n, v);
      if (cand != NONE) {
        etok_next();
        n = cand;
      } else {
        EC->pos = save_pos;
        EC->cur = save_cur;
        EC->has_cur = save_has;
        break;
      }
    } else {
      EC->pos = save_pos;
      EC->cur = save_cur;
      EC->has_cur = save_has;
      break;
    }
  }
  return n;
}

/* Parse optional .{u1, u2, ...} after a constant name; returns list_hc ref or NONE if absent. */
static u32 elab_opt_univ_args(void) {
  if (etok_peek().kind != ETK_DOT) return NONE;
  u32 save_pos = EC->pos;
  elab_tok save_cur = EC->cur;
  int save_has = EC->has_cur;
  etok_next();
  if (etok_peek().kind != ETK_LB) {
    EC->pos = save_pos;
    EC->cur = save_cur;
    EC->has_cur = save_has;
    return NONE;
  }
  etok_next(); /* '{' */
  u32 base = K.sp2;
  if (etok_peek().kind != ETK_RB) {
    for (;;) {
      spush2(elab_parse_level());
      if (etok_peek().kind == ETK_COMMA) {
        etok_next();
        continue;
      }
      break;
    }
  }
  etok_expect(ETK_RB, "elab_rb_univ");
  u32 r = list_hc(K.sp2 - base, K.stk2 + base);
  K.sp2 = base;
  return r;
}

static u32 elab_mk_nat_from_tok(elab_tok t) {
  u32 *acc = nat_alloc(0);
  u32 *ten = nat_small(10u);
  for (u32 i = 0; i < t.len; i++) {
    acc = nat_mul(acc, ten);
    u32 d = (u32)(t.ptr[i] - '0');
    if (d) acc = nat_add(acc, nat_small(d));
  }
  return mk_nat(acc);
}

static u32 elab_mk_str_from_tok(elab_tok t) {
  u32 maxw = (t.len + 3u) / 4u + 1u;
  u32 *sb = abal(1 + maxw);
  for (u32 i = 0; i <= maxw; i++) sb[i] = 0;
  u8 *dst = (u8 *)(sb + 1);
  u32 out = 0;
  for (u32 i = 0; i < t.len; i++) {
    u8 c = t.ptr[i];
    if (c == '\\' && i + 1 < t.len) {
      i++;
      u8 e = t.ptr[i];
      if (e == '\\') dst[out++] = '\\';
      else if (e == '"') dst[out++] = '"';
      else if (e == 'n') dst[out++] = '\n';
      else if (e == 'r') dst[out++] = '\r';
      else if (e == 't') dst[out++] = '\t';
      else if (e == 'x' && i + 2 < t.len) {
        u8 h1 = t.ptr[++i], h2 = t.ptr[++i];
        u32 v1 = (h1 >= 'a') ? (u32)(h1 - 'a' + 10) : (h1 >= 'A') ? (u32)(h1 - 'A' + 10) : (u32)(h1 - '0');
        u32 v2 = (h2 >= 'a') ? (u32)(h2 - 'a' + 10) : (h2 >= 'A') ? (u32)(h2 - 'A' + 10) : (u32)(h2 - '0');
        dst[out++] = (u8)((v1 << 4) | v2);
      } else {
        dst[out++] = e;
      }
    } else {
      dst[out++] = c;
    }
  }
  sb[0] = out;
  return mk_strlit(aref(sb));
}

/* Instantiate constant `n` with optional explicit universe list `uls`, and insert implicit mvars if !expl. */
static u32 elab_const_ref(u32 n, u32 uls, int expl) {
  if (n == NONE || ckind(n) == K_NONE) reject("elab_unknown_const", NONE);
  u32 lps = c_lps(n);
  u32 nl = LST(lps)[0];
  u32 ls;
  if (uls != NONE) {
    if (LST(uls)[0] != nl) reject("elab_univ_arity", NONE);
    ls = uls;
  } else {
    u32 base = K.sp2;
    for (u32 i = 0; i < nl; i++) spush2(elab_fresh_lmv());
    ls = list_hc(nl, K.stk2 + base);
    K.sp2 = base;
  }
  u32 c = mk_const(n, ls);
  if (!expl) {
    u32 ct = elab_whnf(infer(c, 0));
    while (ek(ct) == PI && ebi(ct) != 0) {
      u32 mv = elab_fresh_mv(E(ct)[2]);
      c = mk_app(c, mv);
      ct = elab_whnf(inst1(E(ct)[3], mv));
    }
  }
  return c;
}

static int elab_atom_starts(elab_tok t) {
  if (t.kind == ETK_LP || t.kind == ETK_AT || t.kind == ETK_UNDER || t.kind == ETK_NAT || t.kind == ETK_STR)
    return 1;
  if (t.kind == ETK_IDENT) {
    if (etok_is_kw(t, "fun") || etok_is_kw(t, "forall") || etok_is_kw(t, "let") || etok_is_kw(t, "in") ||
        (t.len == 3 && t.ptr[0] == 0xE2 && t.ptr[1] == 0x88 && t.ptr[2] == 0x80))
      return 0;
    return 1;
  }
  return 0;
}

static u32 elab_parse_atom(u32 exp_ty, int *was_explicit) {
  if (was_explicit) *was_explicit = 0;
  elab_tok t = etok_peek();
  u32 e;
  if (t.kind == ETK_LP) {
    etok_next();
    e = elab_parse_expr(exp_ty);
    if (etok_peek().kind == ETK_COLON) {
      etok_next();
      u32 ty = elab_parse_expr(NONE);
      if (!elab_unify(infer(e, 0), ty)) reject("elab_ascription_mismatch", NONE);
    }
    etok_expect(ETK_RP, "elab_rp");
  } else if (t.kind == ETK_UNDER) {
    etok_next();
    u32 mty = exp_ty != NONE ? exp_ty : elab_fresh_mv(mk_sort(elab_fresh_lmv()));
    e = elab_fresh_mv(mty);
  } else if (t.kind == ETK_NAT) {
    etok_next();
    e = elab_mk_nat_from_tok(t);
  } else if (t.kind == ETK_STR) {
    etok_next();
    e = elab_mk_str_from_tok(t);
  } else if (t.kind == ETK_AT) {
    etok_next();
    elab_tok id = etok_peek();
    if (id.kind != ETK_IDENT) reject("elab_at_ident", NONE);
    etok_next();
    u32 n = elab_resolve_dotted(id.ptr, id.len);
    u32 uls = elab_opt_univ_args();
    e = elab_const_ref(n, uls, 1);
    if (was_explicit) *was_explicit = 1;
  } else if (t.kind == ETK_IDENT) {
    if (etok_is_kw(t, "Prop")) {
      etok_next();
      e = mk_sort(0);
    } else if (etok_is_kw(t, "Type")) {
      etok_next();
      elab_tok nx = etok_peek();
      if (nx.kind == ETK_NAT || nx.kind == ETK_LP ||
          (nx.kind == ETK_IDENT && !etok_is_kw(nx, "fun") && !etok_is_kw(nx, "forall"))) {
        /* Only parse level if followed by a level atom that's a nat/univ param/paren level */
        if (nx.kind == ETK_NAT) {
          e = mk_sort(lsucc(elab_parse_level_atom()));
        } else {
          int is_up = 0;
          if (nx.kind == ETK_IDENT) {
            for (u32 i = 0; i < EC->up_n; i++)
              if (str_eq_bb(EC->up_ptr[i], EC->up_len[i], nx.ptr, nx.len)) is_up = 1;
          }
          if (is_up) e = mk_sort(lsucc(elab_parse_level_atom()));
          else e = mk_sort(lsucc(0));
        }
      } else {
        e = mk_sort(lsucc(0));
      }
    } else if (etok_is_kw(t, "Sort")) {
      etok_next();
      u32 l = elab_parse_level_atom();
      e = mk_sort(l);
    } else if (etok_is_kw(t, "nat_lit")) {
      etok_next();
      elab_tok n = etok_peek();
      if (n.kind != ETK_NAT) reject("elab_nat_lit", NONE);
      etok_next();
      e = elab_mk_nat_from_tok(n);
    } else {
      etok_next();
      /* Check local context first (unless followed by '.<ident>') */
      int found_loc = 0;
      if (etok_peek().kind != ETK_DOT) {
        for (u32 i = EC->loc_n; i-- > 0;) {
          if (str_eq_bb(EC->loc_ptr[i], EC->loc_len[i], t.ptr, t.len)) {
            e = EC->loc_fv[i];
            found_loc = 1;
            break;
          }
        }
      } else {
        /* Could be local.1 (projection!) — check if after '.' is NAT and local exists */
        u32 save_pos = EC->pos;
        elab_tok save_cur = EC->cur;
        int save_has = EC->has_cur;
        etok_next();
        int is_proj = (etok_peek().kind == ETK_NAT);
        EC->pos = save_pos;
        EC->cur = save_cur;
        EC->has_cur = save_has;
        if (is_proj) {
          for (u32 i = EC->loc_n; i-- > 0;) {
            if (str_eq_bb(EC->loc_ptr[i], EC->loc_len[i], t.ptr, t.len)) {
              e = EC->loc_fv[i];
              found_loc = 1;
              break;
            }
          }
        }
      }
      if (!found_loc) {
        u32 n = elab_resolve_dotted(t.ptr, t.len);
        u32 uls = elab_opt_univ_args();
        e = elab_const_ref(n, uls, 0);
      }
    }
  } else {
    reject("elab_expected_atom", NONE);
  }

  /* Postfix numeric projections: e.1, e.2, ... */
  while (etok_peek().kind == ETK_DOT) {
    u32 save_pos = EC->pos;
    elab_tok save_cur = EC->cur;
    int save_has = EC->has_cur;
    etok_next();
    elab_tok nt = etok_peek();
    if (nt.kind == ETK_NAT) {
      etok_next();
      u32 idx = elab_parse_u32(nt);
      if (idx == 0) reject("elab_bad_proj", NONE);
      u32 et = elab_whnf(infer(e, 0));
      u32 head = app_fn(et);
      if (ek(head) != CONST || ckind(E(head)[1]) != K_IND) reject("elab_proj_not_ind", NONE);
      e = mk_proj(E(head)[1], idx - 1u, e);
    } else {
      EC->pos = save_pos;
      EC->cur = save_cur;
      EC->has_cur = save_has;
      break;
    }
  }
  return e;
}

static u32 elab_parse_app(u32 exp_ty) {
  int expl = 0;
  /* Don't push exp_ty into head if arguments follow; check after parsing head */
  u32 f = elab_parse_atom(NONE, &expl);
  while (elab_atom_starts(etok_peek())) {
    u32 ft = elab_whnf(infer(f, 0));
    if (!expl) {
      while (ek(ft) == PI && ebi(ft) != 0) {
        u32 mv = elab_fresh_mv(E(ft)[2]);
        f = mk_app(f, mv);
        ft = elab_whnf(inst1(E(ft)[3], mv));
      }
    }
    if (ek(ft) != PI) reject("elab_not_fn", NONE);
    u32 dom = E(ft)[2];
    int dummy = 0;
    u32 a = elab_parse_atom(dom, &dummy);
    if (!elab_unify(infer(a, 0), dom)) reject("elab_app_mismatch", NONE);
    f = mk_app(f, a);
  }
  if (exp_ty != NONE) {
    if (!elab_unify(infer(f, 0), exp_ty)) reject("elab_type_mismatch", NONE);
  }
  return f;
}

static u32 elab_parse_eq(u32 exp_ty) {
  u32 lhs = elab_parse_app(NONE);
  if (etok_peek().kind == ETK_EQ) {
    etok_next();
    u32 lhty = infer(lhs, 0);
    u32 rhs = elab_parse_app(lhty);
    u32 eq_n = K.B[B_Eq];
    if (eq_n == NONE || ckind(eq_n) == K_NONE) reject("elab_no_eq", NONE);
    u32 u = elab_fresh_lmv();
    u32 lhty_sort = elab_whnf(infer(lhty, 0));
    if (ek(lhty_sort) == SORT) {
      if (!elab_unify_lvl_go(u, E(lhty_sort)[1], 1)) reject("elab_eq_univ", NONE);
    }
    u32 e = mk_app(mk_app(mk_app(mk_const_l(eq_n, u), lhty), lhs), rhs);
    if (exp_ty != NONE && !elab_unify(infer(e, 0), exp_ty)) reject("elab_type_mismatch", NONE);
    return e;
  }
  if (exp_ty != NONE && !elab_unify(infer(lhs, 0), exp_ty)) reject("elab_type_mismatch", NONE);
  return lhs;
}

static u32 elab_parse_arrow(u32 exp_ty) {
  u32 a = elab_parse_eq(NONE);
  if (etok_peek().kind == ETK_ARROW) {
    etok_next();
    u32 b = elab_parse_arrow(NONE);
    u32 r = mk_bind(PI, 0, 0, a, lift(b, 1));
    if (exp_ty != NONE && !elab_unify(infer(r, 0), exp_ty)) reject("elab_type_mismatch", NONE);
    return r;
  }
  if (exp_ty != NONE && !elab_unify(infer(a, 0), exp_ty)) reject("elab_type_mismatch", NONE);
  return a;
}

/* Parse binders for fun (k=LAM) or forall (k=PI). */
static u32 elab_parse_binders(u32 k, u32 exp_ty) {
  u32 saved_loc = EC->loc_n;
  u32 fvs[32], nf = 0;
  u32 cur_exp = exp_ty;
  for (;;) {
    elab_tok t = etok_peek();
    if (k == LAM && t.kind == ETK_FATARROW) {
      etok_next();
      break;
    }
    if (k == PI && t.kind == ETK_COMMA) {
      etok_next();
      break;
    }
    if (t.kind == ETK_LP || t.kind == ETK_LB) {
      u32 bi = (t.kind == ETK_LB) ? 1u : 0u;
      int close_k = (t.kind == ETK_LB) ? ETK_RB : ETK_RP;
      etok_next();
      const u8 *bptrs[16];
      u32 blens[16], nb = 0;
      while (etok_peek().kind == ETK_IDENT || etok_peek().kind == ETK_UNDER) {
        elab_tok nt = etok_next();
        if (nb >= 16) reject("elab_binder_cap", NONE);
        bptrs[nb] = nt.ptr;
        blens[nb] = nt.len;
        nb++;
      }
      if (nb == 0) reject("elab_binder_name", NONE);
      etok_expect(ETK_COLON, "elab_binder_colon");
      u32 bty = elab_parse_expr(NONE);
      etok_expect(close_k, "elab_binder_close");
      for (u32 i = 0; i < nb; i++) {
        if (EC->loc_n >= ELAB_MAX_LOC || nf >= 32) reject("elab_loc_cap", NONE);
        u32 fv = mk_fvar(0, bi, bty, NONE);
        EC->loc_ptr[EC->loc_n] = bptrs[i];
        EC->loc_len[EC->loc_n] = blens[i];
        EC->loc_fv[EC->loc_n] = fv;
        EC->loc_n++;
        fvs[nf++] = fv;
        if (k == LAM && cur_exp != NONE) {
          u32 we = elab_whnf(cur_exp);
          if (ek(we) == PI) {
            if (!elab_unify(bty, E(we)[2])) reject("elab_lam_dom", NONE);
            cur_exp = inst1(E(we)[3], fv);
          } else {
            cur_exp = NONE;
          }
        }
      }
    } else if (t.kind == ETK_IDENT || t.kind == ETK_UNDER) {
      etok_next();
      u32 bty = NONE;
      if (k == LAM && cur_exp != NONE) {
        u32 we = elab_whnf(cur_exp);
        if (ek(we) == PI) {
          bty = E(we)[2];
          cur_exp = E(we)[3];
        } else {
          cur_exp = NONE;
        }
      }
      if (bty == NONE) bty = elab_fresh_mv(mk_sort(elab_fresh_lmv()));
      if (EC->loc_n >= ELAB_MAX_LOC || nf >= 32) reject("elab_loc_cap", NONE);
      u32 fv = mk_fvar(0, 0, bty, NONE);
      if (k == LAM && cur_exp != NONE) cur_exp = inst1(cur_exp, fv);
      EC->loc_ptr[EC->loc_n] = t.ptr;
      EC->loc_len[EC->loc_n] = t.len;
      EC->loc_fv[EC->loc_n] = fv;
      EC->loc_n++;
      fvs[nf++] = fv;
    } else {
      reject("elab_bad_binder", NONE);
    }
  }
  if (nf == 0) reject("elab_empty_binders", NONE);
  u32 body = elab_parse_expr(k == LAM ? cur_exp : NONE);
  EC->loc_n = saved_loc;
  /* Zonk solved metavariables in body and binder types BEFORE abstracting fvs! */
  body = elab_zonk_expr(body, 0, 0);
  for (u32 j = 0; j < nf; j++) {
    u32 fv = fvs[j];
    if (fv >= K.nE) {
      u32 zt = elab_zonk_expr(E(fv)[2], 0, 0);
      K.ae[6 * (fv - K.nE) + 2] = zt;
    }
  }
  return mk_binds(k, nf, fvs, body);
}

static u32 elab_parse_expr(u32 exp_ty) {
  elab_tok t = etok_peek();
  if (etok_is_kw(t, "fun")) {
    etok_next();
    return elab_parse_binders(LAM, exp_ty);
  }
  if (etok_is_kw(t, "forall") ||
      (t.kind == ETK_IDENT && t.len == 3 && t.ptr[0] == 0xE2 && t.ptr[1] == 0x88 && t.ptr[2] == 0x80)) {
    etok_next();
    u32 r = elab_parse_binders(PI, NONE);
    if (exp_ty != NONE && !elab_unify(infer(r, 0), exp_ty)) reject("elab_type_mismatch", NONE);
    return r;
  }
  if (etok_is_kw(t, "let")) {
    etok_next();
    elab_tok nt = etok_peek();
    if (nt.kind != ETK_IDENT && nt.kind != ETK_UNDER) reject("elab_let_name", NONE);
    etok_next();
    u32 ty = NONE;
    if (etok_peek().kind == ETK_COLON) {
      etok_next();
      ty = elab_parse_expr(NONE);
    }
    etok_expect(ETK_ASSIGN, "elab_let_assign");
    u32 val = elab_parse_expr(ty);
    if (ty == NONE) ty = infer(val, 0);
    if (etok_peek().kind == ETK_SEMI || etok_is_kw(etok_peek(), "in")) etok_next();
    if (EC->loc_n >= ELAB_MAX_LOC) reject("elab_loc_cap", NONE);
    u32 fv = mk_fvar(0, 0, ty, val);
    u32 saved = EC->loc_n;
    EC->loc_ptr[EC->loc_n] = nt.ptr;
    EC->loc_len[EC->loc_n] = nt.len;
    EC->loc_fv[EC->loc_n] = fv;
    EC->loc_n++;
    u32 body = elab_parse_expr(exp_ty);
    EC->loc_n = saved;
    body = elab_zonk_expr(body, 0, 0);
    ty = elab_zonk_expr(ty, 0, 0);
    val = elab_zonk_expr(val, 0, 0);
    return mk_let(0, ty, val, abstr(body, 1, &fv), 0);
  }
  return elab_parse_arrow(exp_ty);
}

/* Elaborate a surface string into a zonked, kernel-checked expression.
 * Sets *ty_out to its kernel-inferred type. */
static u32 elab_string_with_ctx(const u8 *src, u32 len, u32 exp_ty, u64 fuel, u32 *ty_out) {
  EC->src = src;
  EC->len = len;
  EC->pos = 0;
  EC->has_cur = 0;
  EC->mv_n = 0;
  EC->mv_trail_n = 0;
  EC->lmv_n = 0;
  EC->lmv_trail_n = 0;
  EC->lc_n = 0;
  EC->loc_n = 0;
  EC->unify_fuel = fuel ? fuel : 100000u;
  EC->unify_steps = 0;

  u32 raw = elab_parse_expr(exp_ty);
  if (etok_peek().kind != ETK_EOF) reject("elab_trailing_tokens", NONE);
  if (!elab_solve_lcons()) reject("elab_univ_unify", NONE);
  int unsolved = 0;
  u32 term = elab_zonk_expr(raw, 1, &unsolved);
  if (unsolved) reject("elab_unsolved_mvar", NONE);

  /* Set cur_lps from declared universe params */
  if (EC->up_n > 0) {
    K.cur_lps = list_hc(EC->up_n, EC->up_nm);
  } else {
    K.cur_lps = K.nil;
  }
  K.safety = SAFE;
  new_gen();
  closed(term);
  u32 ty = infer(term, 1);
  if (exp_ty != NONE) {
    int u2 = 0;
    u32 et = elab_zonk_expr(exp_ty, 1, &u2);
    if (u2 || !def_eq(ty, et)) reject("elab_expected_mismatch", NONE);
  }
  if (ty_out) *ty_out = ty;
  return term;
}

/* Helper to allocate and zero EC in K.ab */
static void elab_init_ctx(void) {
  u32 nw = (u32)((sizeof(elab_ctx) + 3u) / 4u);
  u32 *p = abal(nw);
  lk_zero(p, nw);
  EC = (elab_ctx *)p;
}

/* Parse "universes: u v\nexpected: ...\nterm: ..." or raw expression. */
static void elab_parse_universes_line(const u8 *p, u32 len) {
  u32 i = 0;
  while (i < len) {
    while (i < len && (p[i] == ' ' || p[i] == '\t' || p[i] == ',')) i++;
    u32 s = i;
    while (i < len && is_ident_cont(p[i])) i++;
    if (i > s && EC->up_n < ELAB_MAX_UP) {
      u32 nm = elab_mk_str_name(p + s, i - s);
      EC->up_ptr[EC->up_n] = p + s;
      EC->up_len[EC->up_n] = i - s;
      EC->up_nm[EC->up_n] = nm;
      EC->up_n++;
    } else if (i == s) {
      i++;
    }
  }
}

/* Collect transitive axiom bitset of an arbitrary arena expression into dst[0..K.axw). */
static void ax_collect_expr(u32 e, u32 *dst) {
  for (u32 i = 0; i < K.axw; i++) dst[i] = 0;
  u32 base = K.sp;
  spush(e);
  while (K.sp > base) {
    u32 x = K.stk[--K.sp];
    const u32 *X = E(x);
    switch (X[0] & 15u) {
    case CONST: {
      u32 r = ENV(X[1])[3];
      if (r) {
        const u32 *src = K.axs + (r - 1) * K.axw;
        for (u32 i = 0; i < K.axw; i++) dst[i] |= src[i];
      }
      break;
    }
    case APP: spush(X[1]); spush(X[2]); break;
    case LAM:
    case PI: spush(X[2]); spush(X[3]); break;
    case LET: spush(X[2]); spush(X[3]); spush(X[4]); break;
    case MDATA: spush(X[1]); break;
    case PROJ: spush(X[3]); break;
    default: break;
    }
  }
}

static void put_axbits(const u32 *bits) {
  lk_putc('[');
  int first = 1;
  for (u32 o = 0; o < K.nax; o++) {
    if ((bits[o / 32u] >> (o % 32u)) & 1u) {
      if (!first) lk_putc(',');
      first = 0;
      put_name(K.axlist[o]);
    }
  }
  lk_putc(']');
}

/* Helper: trim leading/trailing ASCII whitespace */
static void trim_span(const u8 **pp, u32 *pl) {
  const u8 *p = *pp;
  u32 l = *pl;
  while (l && (p[0] == ' ' || p[0] == '\t' || p[0] == '\r' || p[0] == '\n')) {
    p++;
    l--;
  }
  while (l && (p[l - 1] == ' ' || p[l - 1] == '\t' || p[l - 1] == '\r' || p[l - 1] == '\n')) l--;
  *pp = p;
  *pl = l;
}

static int line_starts(const u8 *p, u32 l, const char *pfx, const u8 **rest, u32 *rlen) {
  u32 i = 0;
  while (pfx[i]) {
    if (i >= l || p[i] != (u8)pfx[i]) return 0;
    i++;
  }
  const u8 *r = p + i;
  u32 rl = l - i;
  trim_span(&r, &rl);
  *rest = r;
  *rlen = rl;
  return 1;
}

static int run_elab_mode(const lk_config *c) {
  if (!c->aux || c->aux_len == 0) {
    out_s("elab reject(no_input)\n");
    return 1;
  }
  new_gen();
  K.aen = K.aln = K.ann = K.abn = 0;
  K.sp = K.sp2 = 0;
  K.steps = 0;
  if (__builtin_setjmp(K.jb)) {
    out_s("elab reject(");
    out_s(K.rej ? K.rej : "elab");
    out_s(")\n");
    return 1;
  }
  elab_init_ctx();

  const u8 *exp_p = 0, *term_p = 0;
  u32 exp_l = 0, term_l = 0;
  u64 efuel = c->fuel ? c->fuel : 100000u;

  /* Scan lines for optional "universes:", "expected:", "term:", "fuel:" headers */
  u32 pos = 0;
  int has_headers = 0;
  while (pos < c->aux_len) {
    u32 s = pos;
    while (pos < c->aux_len && c->aux[pos] != '\n') pos++;
    u32 e = pos;
    if (pos < c->aux_len) pos++;
    const u8 *lp = c->aux + s;
    u32 ll = e - s;
    trim_span(&lp, &ll);
    if (!ll) continue;
    const u8 *rv;
    u32 rl;
    if (line_starts(lp, ll, "universes:", &rv, &rl)) {
      elab_parse_universes_line(rv, rl);
      has_headers = 1;
    } else if (line_starts(lp, ll, "expected:", &rv, &rl)) {
      exp_p = rv;
      exp_l = rl;
      has_headers = 1;
    } else if (line_starts(lp, ll, "term:", &rv, &rl)) {
      term_p = rv;
      term_l = rl;
      has_headers = 1;
    } else if (line_starts(lp, ll, "fuel:", &rv, &rl)) {
      u64 v = 0;
      for (u32 i = 0; i < rl && rv[i] >= '0' && rv[i] <= '9'; i++) v = v * 10u + (u64)(rv[i] - '0');
      if (v) efuel = v;
      has_headers = 1;
    }
  }
  if (!has_headers) {
    term_p = c->aux;
    term_l = c->aux_len;
  }
  if (!term_p || !term_l) reject("elab_no_term", NONE);

  u32 exp_ty = NONE;
  if (exp_p && exp_l) {
    u32 et_sort = NONE;
    exp_ty = elab_string_with_ctx(exp_p, exp_l, NONE, efuel, &et_sort);
    ensure_sort(et_sort, exp_ty);
  }
  u32 ty = NONE;
  u32 term = elab_string_with_ctx(term_p, term_l, exp_ty, efuel, &ty);

  u32 *axb = abal(K.axw ? K.axw : 1u);
  ax_collect_expr(term, axb);
  u32 *axb2 = abal(K.axw ? K.axw : 1u);
  ax_collect_expr(ty, axb2);
  for (u32 i = 0; i < K.axw; i++) axb[i] |= axb2[i];

  out_s("elab_term ");
  canon_print_stdout(term);
  out_s("\nelab_type ");
  canon_print_stdout(ty);
  out_s("\nverdict derived");
  put_axbits(axb);
  lk_putc('\n');
  return 0;
}
