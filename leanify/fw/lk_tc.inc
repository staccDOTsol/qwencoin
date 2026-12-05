/* lk_tc.inc: type inference, weak head normalisation and definitional equality.
 * The algorithm is the Lean 4 kernel's, with nanoda_lib's choices where the two differ
 * (argument order of the application check, the Bool.true shortcut after whnf_core, level
 * decision procedure, unit-like and eta-struct order). */

/* ================================================================== primitives and pins */

static int prim_ok(u32 b) {
  u32 n = K.B[b];
  if (n == NONE || ckind(n) == K_NONE) return 0;
  if (K.flags & LKF_TRUST_PRIMS) return 1;
  return (ENV(n)[0] & F_PIN_OK) != 0;
}
static int nat_ok(void) { return prim_ok(B_Nat) && prim_ok(B_Nat_zero) && prim_ok(B_Nat_succ); }
static int str_ok(void) {
  return nat_ok() && prim_ok(B_String) && prim_ok(B_String_ofList) && prim_ok(B_Char) && prim_ok(B_Char_ofNat) &&
         prim_ok(B_List) && prim_ok(B_List_nil) && prim_ok(B_List_cons);
}

/* ================================================================== environment views */

static u32 c_type(u32 n) {
  const u32 *r = crec(n);
  return ckind(n) >= K_IND ? r[2] : r[3];
}
static u32 c_lps(u32 n) {
  const u32 *r = crec(n);
  return ckind(n) >= K_IND ? r[1] : r[2];
}
/* inductive sub-record: name lps type nparams nindices all ctors nnested flags(rec|unsafe<<1|reflexive<<2) */
static int is_struct_like(u32 n) {
  if (ckind(n) != K_IND) return 0;
  const u32 *r = crec(n);
  return LST(r[6])[0] == 1 && r[4] == 0 && !(r[8] & 1u);
}

static void check_level(u32 l, u32 at) {
  if (!lparams_ok(l, K.cur_lps)) reject("undef_univ", at);
}

static u32 ensure_sort(u32 t, u32 at) {
  if (ek(t) == SORT) return E(t)[1];
  u32 w = whnf(t);
  if (ek(w) == SORT) return E(w)[1];
  reject("not_sort", at);
}
static u32 ensure_pi(u32 t, u32 at) {
  if (ek(t) == PI) return t;
  u32 w = whnf(t);
  if (ek(w) == PI) return w;
  reject("not_pi", at);
}
static u32 sort_of(u32 e, int chk) { return ensure_sort(infer(e, chk), e); }

/* the level of the sort a type t lives in, NONE if t's type is not a sort */
static u32 type_level(u32 t) {
  u32 s = whnf(infer(t, 0));
  return ek(s) == SORT ? E(s)[1] : NONE;
}
/* is the type t a proposition (t : Prop)? */
static int is_prop(u32 t) {
  u32 l = type_level(t);
  return l != NONE && lis_zero(l);
}

static int lvls_eq_antisymm(u32 a, u32 b) {
  const u32 *A = LST(a), *B = LST(b);
  if (A[0] != B[0]) return 0;
  for (u32 i = 0; i < A[0]; i++)
    if (!leq_antisymm(A[1 + i], B[1 + i])) return 0;
  return 1;
}

/* ================================================================== literals */

static u32 mk_nat(u32 *p) { return mk_natlit(aref(p)); }
static u32 mk_bool(int b) { return mk_const0(K.B[b ? B_Bool_true : B_Bool_false]); }

static const u32 *nat_val(u32 e) {
  if (ek(e) == LITNAT) return LST(E(e)[1]);
  if (is_const0(e, K.B[B_Nat_zero])) return LST(K.nil);
  return 0;
}

static u32 nat_lit_ctor(u32 e) {
  const u32 *N = LST(E(e)[1]);
  if (!N[0]) return mk_const0(K.B[B_Nat_zero]);
  return mk_app(mk_const0(K.B[B_Nat_succ]), mk_nat(nat_sub(N, LST(K.one))));
}

/* "abc" ~> String.ofList [Char.ofNat 97, Char.ofNat 98, Char.ofNat 99] */
static u32 str_lit_ctor(u32 e) {
  if (!str_ok()) return NONE;
  const u32 *S = LST(E(e)[1]);
  u32 len = S[0], i = 0, base2 = K.sp2;
  const u8 *b = (const u8 *)(S + 1);
  while (i < len) {
    u32 cp = utf8_next(b, len, &i);
    if (cp == NONE) reject("bad_utf8", e);
    spush2(cp);
  }
  u32 ch = mk_const0(K.B[B_Char]);
  u32 r = mk_app(mk_const(K.B[B_List_nil], K.lz), ch);
  u32 cons = mk_app(mk_const(K.B[B_List_cons], K.lz), ch);
  u32 ofn = mk_const0(K.B[B_Char_ofNat]);
  for (u32 j = K.sp2; j-- > base2;) r = mk_app(mk_app(cons, mk_app(ofn, mk_nat(nat_small(K.stk2[j])))), r);
  K.sp2 = base2;
  return mk_app(mk_const0(K.B[B_String_ofList]), r);
}
static u32 str_lit_to_ctor_reducing(u32 e) {
  u32 c = str_lit_ctor(e);
  return c == NONE ? NONE : whnf(c);
}

static u32 lit_type(u32 e) {
  if (ek(e) == LITNAT) {
    if (!nat_ok()) reject("untrusted_nat_literal", e);
    return mk_const0(K.B[B_Nat]);
  }
  if (!str_ok()) reject("untrusted_string_literal", e);
  return mk_const0(K.B[B_String]);
}

/* ================================================================== inference */

static u32 infer_const(u32 e, int chk) {
  const u32 *X = E(e);
  u32 n = X[1], ls = X[2];
  if (ckind(n) == K_NONE) reject("unknown_const", e);
  u32 lps = c_lps(n);
  if (LST(lps)[0] != X[3]) reject("univ_arity", e);
  if (chk) {
    u32 fl = ENV(n)[0];
    if ((fl & F_UNSAFE) && K.safety != UNSAFE) reject("unsafe_const", e);
    if ((fl & F_PARTIAL) && K.safety == SAFE) reject("partial_const", e);
    const u32 *L = LST(ls);
    for (u32 i = 0; i < L[0]; i++) check_level(L[1 + i], e);
  }
  return inst_lps(c_type(n), lps, ls);
}

static int is_eager_app(u32 a) {
  u32 n = K.B[B_eagerReduce];
  return n != NONE && ek(a) == APP && ek(E(a)[1]) == APP && is_const_n(E(E(a)[1])[1], n);
}

static u32 infer_app(u32 e, int chk) {
  u32 base = K.sp;
  u32 f = push_args(e), n = K.sp - base;
  u32 ft = infer(f, chk), j = 0;
  for (u32 i = 0; i < n; i++) {
    if (ek(ft) != PI) {
      ft = ensure_pi(inst_rev(ft, i - j, K.stk + base + j), e);
      j = i;
    }
    if (chk) {
      u32 a = K.stk[base + i];
      u32 at = infer(a, 1);
      u32 bt = inst_rev(E(ft)[2], i - j, K.stk + base + j);
      int saved = K.eager;
      if (is_eager_app(a)) K.eager = 1;
      if (!def_eq(bt, at)) reject("app_type_mismatch", e);
      K.eager = saved;
    }
    ft = E(ft)[3];
  }
  u32 r = inst_rev(ft, n - j, K.stk + base + j);
  K.sp = base;
  return r;
}

static u32 infer_lambda(u32 e, int chk) {
  u32 base = K.sp;
  while (ek(e) == LAM) {
    const u32 *X = E(e);
    u32 t = inst_rev(X[2], K.sp - base, K.stk + base);
    if (chk) sort_of(t, 1);
    spush(mk_fvar(X[1], (X[0] >> 4) & 3u, t, NONE));
    e = X[3];
  }
  u32 n = K.sp - base;
  u32 bt = infer(inst_rev(e, n, K.stk + base), chk);
  u32 r = mk_binds(PI, n, K.stk + base, bt);
  K.sp = base;
  return r;
}

static u32 infer_pi(u32 e, int chk) {
  u32 base = K.sp, base2 = K.sp2;
  while (ek(e) == PI) {
    const u32 *X = E(e);
    u32 t = inst_rev(X[2], K.sp - base, K.stk + base);
    u32 l = sort_of(t, chk);
    spush2(l);
    spush(mk_fvar(X[1], (X[0] >> 4) & 3u, t, NONE));
    e = X[3];
  }
  u32 n = K.sp - base;
  u32 l = sort_of(inst_rev(e, n, K.stk + base), chk);
  for (u32 i = n; i-- > 0;) l = limax(K.stk2[base2 + i], l);
  K.sp = base;
  K.sp2 = base2;
  return mk_sort(l);
}

static u32 infer_let(u32 e, int chk) {
  const u32 *X = E(e);
  if (chk) {
    sort_of(X[2], 1);
    if (!def_eq(infer(X[3], 1), X[2])) reject("let_type_mismatch", e);
  }
  return infer(inst1(X[4], X[3]), chk);
}

static u32 infer_proj(u32 e, int chk) {
  const u32 *X = E(e);
  u32 sn = X[1], idx = X[2], s = X[3];
  u32 st = whnf(infer(s, chk));
  u32 base = K.sp;
  u32 I = push_args(st), n = K.sp - base;
  if (ek(I) != CONST || E(I)[1] != sn || ckind(sn) != K_IND) reject("bad_proj", e);
  const u32 *ir = crec(sn);
  const u32 *cs = LST(ir[6]);
  if (cs[0] != 1 || n != ir[3] + ir[4]) reject("bad_proj", e);
  u32 c = cs[1];
  if (ckind(c) != K_CTOR || LST(c_lps(c))[0] != E(I)[3]) reject("bad_proj", e);
  u32 r = inst_lps(c_type(c), c_lps(c), E(I)[2]);
  for (u32 i = 0; i < ir[3]; i++) {
    r = whnf(r);
    if (ek(r) != PI) reject("bad_proj", e);
    r = inst1(E(r)[3], K.stk[base + i]);
  }
  int isprop = is_prop(st);
  for (u32 i = 0; i < idx; i++) {
    r = whnf(r);
    if (ek(r) != PI) reject("bad_proj", e);
    const u32 *R = E(r);
    if (lbr(R[3])) {
      if (isprop && !is_prop(R[2])) reject("bad_proj", e);
      r = inst1(R[3], mk_proj(sn, i, s));
    } else
      r = R[3];
  }
  r = whnf(r);
  if (ek(r) != PI) reject("bad_proj", e);
  u32 d = E(r)[2];
  if (isprop && !is_prop(d)) reject("bad_proj", e);
  K.sp = base;
  return d;
}

static u32 infer(u32 e, int chk) {
  u32 r;
  if (cget(C_INFC, e, 0, &r)) return r;
  if (!chk && cget(C_INFI, e, 0, &r)) return r;
  tick();
  const u32 *X = E(e);
  switch (X[0] & 15u) {
  case BVAR: reject("loose_bvar", e);
  case FVAR: r = X[2]; break;
  case SORT:
    if (chk) check_level(X[1], e);
    r = mk_sort(lsucc(X[1]));
    break;
  case CONST: r = infer_const(e, chk); break;
  case APP: r = infer_app(e, chk); break;
  case LAM: r = infer_lambda(e, chk); break;
  case PI: r = infer_pi(e, chk); break;
  case LET: r = infer_let(e, chk); break;
  case LITNAT:
  case LITSTR: r = lit_type(e); break;
  case MDATA: r = infer(X[1], chk); break;
  case PROJ: r = infer_proj(e, chk); break;
  default: reject("bad_expr", e);
  }
  cput(chk ? C_INFC : C_INFI, e, 0, r);
  return r;
}

/* ================================================================== reduction */

static u32 reduce_proj_core(u32 sn, u32 idx, u32 s) {
  if (ek(s) == LITSTR) {
    u32 c = str_lit_to_ctor_reducing(s);
    if (c != NONE) s = c;
  }
  u32 base = K.sp, r = NONE;
  u32 f = push_args(s), n = K.sp - base;
  if (ek(f) == CONST && ckind(E(f)[1]) == K_CTOR) {
    const u32 *c = crec(E(f)[1]); /* name lps type induct cidx nparams nfields unsafe */
    if (c[3] == sn && idx < n && c[5] < n - idx) r = K.stk[base + c[5] + idx];
  }
  K.sp = base;
  return r;
}
static u32 reduce_proj(u32 sn, u32 idx, u32 s, int cheap) {
  return reduce_proj_core(sn, idx, cheap ? whnf_core(s, 1) : whnf(s));
}

static int is_ctor_app(u32 e) {
  u32 f = app_fn(e);
  return ek(f) == CONST && ckind(E(f)[1]) == K_CTOR;
}

static u32 to_ctor_when_k(u32 major, u32 rn) {
  const u32 *R = crec(rn); /* name lps type all nparams nindices nmotives nminors rules flags */
  u32 mt = whnf(infer(major, 0));
  u32 base = K.sp, r = NONE;
  u32 f = push_args(mt), n = K.sp - base;
  if (ek(f) == CONST && E(f)[1] == ENV(rn)[4] && ckind(E(f)[1]) == K_IND && R[4] <= n) {
    const u32 *cs = LST(crec(E(f)[1])[6]);
    if (cs[0]) {
      u32 ca = mk_apps(mk_const(cs[1], E(f)[2]), R[4], K.stk + base);
      if (def_eq(mt, infer(ca, 0))) r = ca;
    }
  }
  K.sp = base;
  return r;
}

static u32 expand_eta_struct(u32 et, u32 e) {
  u32 base = K.sp, r = NONE;
  u32 f = push_args(et), n = K.sp - base;
  if (ek(f) == CONST && ckind(E(f)[1]) == K_IND) {
    u32 I = E(f)[1];
    const u32 *cs = LST(crec(I)[6]);
    if (cs[0] && ckind(cs[1]) == K_CTOR) {
      const u32 *c = crec(cs[1]);
      if (c[5] <= n) {
        r = mk_apps(mk_const(cs[1], E(f)[2]), c[5], K.stk + base);
        for (u32 i = 0; i < c[6]; i++) r = mk_app(r, mk_proj(I, i, e));
      }
    }
  }
  K.sp = base;
  return r;
}

static u32 iota_try_eta_struct(u32 ind, u32 e) {
  if (ind == NONE || !is_struct_like(ind) || is_ctor_app(e)) return e;
  u32 et = whnf(infer(e, 0));
  if (!is_const_n(app_fn(et), ind) || is_prop(et)) return e;
  u32 r = expand_eta_struct(et, e);
  return r == NONE ? e : r;
}

static u32 reduce_rec(u32 f, u32 n, const u32 *args) {
  u32 rn = E(f)[1];
  if (ckind(rn) != K_REC) return NONE;
  const u32 *R = crec(rn);
  u32 np = R[4], nidx = R[5], nmot = R[6], nmin = R[7];
  u32 mi = np + nmot + nmin + nidx;
  if (mi >= n || LST(R[1])[0] != E(f)[3]) return NONE;
  u32 major = args[mi];
  if (R[9] & 1u) {
    u32 c = to_ctor_when_k(major, rn);
    if (c != NONE) major = c;
  }
  major = whnf(major);
  if (ek(major) == LITNAT) {
    if (!nat_ok()) return NONE;
    major = nat_lit_ctor(major);
  } else if (ek(major) == LITSTR) {
    u32 c = str_lit_to_ctor_reducing(major);
    if (c == NONE) return NONE;
    major = c;
  } else
    major = iota_try_eta_struct(ENV(rn)[4], major);
  u32 mf = app_fn(major);
  if (ek(mf) != CONST) return NONE;
  const u32 *rules = LST(R[8]);
  u32 nr = rules[0] / 3, j = 0;
  while (j < nr && rules[1 + 3 * j] != E(mf)[1]) j++;
  if (j == nr) return NONE;
  u32 nf = rules[2 + 3 * j], rhs = rules[3 + 3 * j];
  u32 base = K.sp;
  push_args(major);
  u32 mn = K.sp - base;
  if (nf > mn) {
    K.sp = base;
    return NONE;
  }
  u32 r = inst_lps(rhs, R[1], E(f)[2]);
  r = mk_apps(r, np + nmot + nmin, args);
  r = mk_apps(r, nf, K.stk + base + (mn - nf));
  r = mk_apps(r, n - mi - 1, args + mi + 1);
  K.sp = base;
  return r;
}

static u32 reduce_quot(u32 f, u32 n, const u32 *args) {
  u32 c = E(f)[1], mkp, rest;
  if (ckind(c) != K_QUOT) return NONE;
  if (c == K.B[B_Quot_lift]) {
    mkp = 5;
    rest = 6;
  } else if (c == K.B[B_Quot_ind]) {
    mkp = 4;
    rest = 5;
  } else
    return NONE;
  if (n <= mkp) return NONE;
  u32 q = whnf(args[mkp]);
  if (!(ek(q) == APP && is_const_n(app_fn(q), K.B[B_Quot_mk]) && app_nargs(q) == 3)) return NONE;
  return mk_apps(mk_app(args[3], E(q)[2]), n - rest, args + rest);
}

static u32 whnf_core(u32 e, int cheap) {
  const u32 *X = E(e);
  u32 k = X[0] & 15u, r;
  switch (k) {
  case APP:
  case LET:
  case PROJ: break;
  case MDATA: return whnf_core(X[1], cheap);
  default: return e;
  }
  if (cget(C_WHNFC, e, 0, &r)) return r;
  tick();
  u32 base = K.sp;
  u32 f = push_args(e), n = K.sp - base;
  int cache = 0;
  r = e;
  switch (ek(f)) {
  case PROJ: {
    const u32 *P = E(f);
    u32 v = reduce_proj(P[1], P[2], P[3], cheap);
    if (v != NONE) {
      r = whnf_core(mk_apps(v, n, K.stk + base), cheap);
      cache = 1;
    }
    break;
  }
  case LAM: {
    u32 m = 0, b = f;
    while (ek(b) == LAM && m < n) {
      b = E(b)[3];
      m++;
    }
    b = inst_rev(b, m, K.stk + base);
    r = whnf_core(mk_apps(b, n - m, K.stk + base + m), cheap);
    cache = 1;
    break;
  }
  case LET: {
    const u32 *L = E(f);
    r = whnf_core(mk_apps(inst1(L[4], L[3]), n, K.stk + base), cheap);
    cache = 1;
    break;
  }
  case MDATA:
    r = whnf_core(mk_apps(E(f)[1], n, K.stk + base), cheap);
    cache = 1;
    break;
  case CONST: {
    u32 v = reduce_quot(f, n, K.stk + base);
    if (v == NONE) v = reduce_rec(f, n, K.stk + base);
    if (v != NONE) {
      r = whnf_core(v, cheap);
      cache = 1;
    }
    break;
  }
  default: break;
  }
  K.sp = base;
  if (cache && !cheap) cput(C_WHNFC, e, 0, r);
  return r;
}

static u32 unfold_def(u32 e) {
  u32 f = app_fn(e);
  if (ek(f) != CONST) return NONE;
  u32 n = E(f)[1], k = ckind(n);
  if (k != K_DEF && k != K_THM) return NONE;
  const u32 *R = crec(n); /* kind name lps type value ... */
  if (LST(R[2])[0] != E(f)[3]) return NONE;
  u32 v = inst_lps(R[4], R[2], E(f)[2]);
  if (f == e) return v;
  u32 base = K.sp;
  push_args(e);
  u32 r = mk_apps(v, K.sp - base, K.stk + base);
  K.sp = base;
  return r;
}

static u32 reduce_nat(u32 e) {
  if (ek(e) != APP || !nat_ok()) return NONE;
  u32 f1 = E(e)[1];
  if (ek(f1) == CONST) {
    if (!is_const0(f1, K.B[B_Nat_succ])) return NONE;
    const u32 *v = nat_val(whnf(E(e)[2]));
    if (!v) return NONE;
    return mk_nat(nat_add(v, LST(K.one)));
  }
  if (ek(f1) != APP) return NONE;
  u32 f = E(f1)[1];
  if (ek(f) != CONST || E(f)[3]) return NONE;
  u32 nm = E(f)[1], op;
  for (op = B_Nat_add; op <= B_Nat_pow; op++)
    if (K.B[op] == nm) break;
  if (op > B_Nat_pow || !prim_ok(op)) return NONE;
  const u32 *a = nat_val(whnf(E(f1)[2]));
  if (!a) return NONE;
  const u32 *b = nat_val(whnf(E(e)[2]));
  if (!b) return NONE;
  u32 *r, s;
  switch (op) {
  case B_Nat_add: r = nat_add(a, b); break;
  case B_Nat_sub: r = nat_sub(a, b); break;
  case B_Nat_mul: r = nat_mul(a, b); break;
  case B_Nat_div:
    if (!b[0])
      r = nat_alloc(0);
    else
      nat_divmod(a, b, &r, 0);
    break;
  case B_Nat_mod:
    if (!b[0])
      r = nat_add(a, LST(K.nil));
    else
      nat_divmod(a, b, 0, &r);
    break;
  case B_Nat_gcd: r = nat_gcd(a, b); break;
  case B_Nat_beq:
  case B_Nat_ble:
    if (!prim_ok(B_Bool) || !prim_ok(B_Bool_true) || !prim_ok(B_Bool_false)) return NONE;
    return mk_bool(op == B_Nat_beq ? nat_cmp(a, b) == 0 : nat_cmp(a, b) <= 0);
  case B_Nat_land: r = nat_bitop(a, b, 0); break;
  case B_Nat_lor: r = nat_bitop(a, b, 1); break;
  case B_Nat_xor: r = nat_bitop(a, b, 2); break;
  case B_Nat_shiftLeft:
    if (!nat_u32(b, &s) || (a[0] && s > (1u << 24))) return NONE;
    r = nat_shl(a, s);
    break;
  case B_Nat_shiftRight:
    if (!nat_u32(b, &s))
      r = nat_alloc(0);
    else
      r = nat_shr(a, s);
    break;
  case B_Nat_pow:
    if (!nat_u32(b, &s) || s > (1u << 24)) return NONE;
    if (nat_bits(a) > 1 && (u64)nat_bits(a) * s > (1u << 26)) return NONE;
    r = nat_pow(a, s);
    break;
  default: return NONE;
  }
  return mk_nat(r);
}

static u32 whnf(u32 e) {
  u32 r;
  switch (ek(e)) {
  case APP:
  case LET:
  case PROJ:
  case CONST: break;
  case MDATA: return whnf(E(e)[1]);
  default: return e;
  }
  if (cget(C_WHNF, e, 0, &r)) return r;
  u32 c = e;
  for (;;) {
    tick();
    u32 w = whnf_core(c, 0);
    u32 v = reduce_nat(w);
    if (v == NONE) v = unfold_def(w);
    if (v == NONE) {
      cput(C_WHNF, e, 0, w);
      return w;
    }
    c = v;
  }
}

/* ================================================================== definitional equality */

static int is_bool_true(u32 e) { return is_const0(e, K.B[B_Bool_true]); }

static int def_eq_binder(u32 x, u32 y) {
  u32 base = K.sp;
  for (;;) {
    u32 kx = ek(x);
    if (kx != ek(y) || (kx != PI && kx != LAM)) break;
    const u32 *X = E(x), *Y = E(y);
    u32 i = K.sp - base;
    u32 t1 = inst_rev(X[2], i, K.stk + base), t2 = inst_rev(Y[2], i, K.stk + base);
    if (!def_eq(t1, t2)) {
      K.sp = base;
      return 0;
    }
    spush(mk_fvar(X[1], (X[0] >> 4) & 3u, t1, NONE));
    x = X[3];
    y = Y[3];
  }
  u32 n = K.sp - base;
  int r = def_eq(inst_rev(x, n, K.stk + base), inst_rev(y, n, K.stk + base));
  K.sp = base;
  return r;
}

static int quick_eq(u32 x, u32 y) {
  if (x == y) return 1;
  u32 lo = x < y ? x : y, hi = x ^ y ^ lo;
  if (cget(C_EQ, lo, hi, 0)) return 1;
  if (alpha_eq(x, y)) {
    cput(C_EQ, lo, hi, 1);
    return 1;
  }
  u32 kx = ek(x), ky = ek(y);
  if (kx == SORT && ky == SORT) return leq_antisymm(E(x)[1], E(y)[1]);
  if (kx == ky && (kx == PI || kx == LAM)) return def_eq_binder(x, y);
  if (kx == ky && (kx == LITNAT || kx == LITSTR)) return 0; /* distinct literals (alpha_eq compared the values) */
  return -1;
}

static int proof_irrel(u32 x, u32 y) {
  u32 xt = infer(x, 0);
  if (!is_prop(xt)) return -1;
  return def_eq(xt, infer(y, 0));
}

static int applied_def(u32 e, u32 *nm, u32 *hk, u32 *hh) {
  u32 f = app_fn(e);
  if (ek(f) != CONST) return 0;
  u32 n = E(f)[1], k = ckind(n);
  if (k == K_DEF) {
    const u32 *R = crec(n);
    *nm = n;
    *hk = R[5];
    *hh = R[6];
    return 1;
  }
  if (k == K_THM) {
    *nm = n;
    *hk = 0;
    *hh = 0;
    return 1;
  }
  return 0;
}

static u32 delta(u32 e) {
  u32 u = unfold_def(e);
  if (u == NONE) reject("univ_arity", e);
  return whnf_core(u, 1);
}

/* nanoda's ReducibilityHint::is_lt: hint kinds 0 opaque, 1 abbrev, 2 regular(height) */
static int hint_lt(u32 ak, u32 ah, u32 bk, u32 bh) {
  if (bk == 0) return 0;
  if (ak == 1) return 0;
  if (ak == 0) return 1;
  if (bk == 1) return 1;
  return ah < bh;
}

static u32 try_unfold_proj_app(u32 e) {
  if (ek(app_fn(e)) != PROJ) return NONE;
  u32 w = whnf_core(e, 0);
  return w != e ? w : NONE;
}

static int is_nat_zero(u32 e) {
  if (ek(e) == LITNAT) return LST(E(e)[1])[0] == 0;
  return is_const0(e, K.B[B_Nat_zero]);
}
static u32 pred_of_succ(u32 e) {
  if (ek(e) == APP && is_const0(E(e)[1], K.B[B_Nat_succ])) return E(e)[2];
  if (ek(e) == LITNAT) {
    const u32 *N = LST(E(e)[1]);
    if (!N[0]) return NONE;
    return mk_nat(nat_sub(N, LST(K.one)));
  }
  return NONE;
}
static int def_eq_nat(u32 x, u32 y) {
  if (!nat_ok()) return -1;
  if (is_nat_zero(x) && is_nat_zero(y)) return 1;
  if (ek(x) == LITNAT && ek(y) == LITNAT) return nats_eq(E(x)[1], E(y)[1]);
  u32 px = pred_of_succ(x);
  if (px == NONE) return -1;
  u32 py = pred_of_succ(y);
  if (py == NONE) return -1;
  return def_eq(px, py);
}

static int delta_try_nat(u32 x, u32 y) {
  int r = def_eq_nat(x, y);
  if (r >= 0) return r;
  if ((!hasfv(x) && !hasfv(y)) || K.eager) {
    u32 x2 = reduce_nat(x);
    if (x2 != NONE) return def_eq(x2, y);
    u32 y2 = reduce_nat(y);
    if (y2 != NONE) return def_eq(x, y2);
  }
  return -1;
}

static int try_eq_const_app(u32 x, u32 xn, u32 xk, u32 xh, u32 y, u32 yn, u32 yk, u32 yh) {
  if (xn != yn || xk != 2 || yk != 2 || xh != yh) return -1;
  if (ek(x) != APP || ek(y) != APP) return -1;
  u32 lo = x < y ? x : y, hi = x ^ y ^ lo;
  if (cget(C_CONGR, lo, hi, 0)) return -1;
  if (app_nargs(x) == app_nargs(y) && lvls_eq_antisymm(E(app_fn(x))[2], E(app_fn(y))[2])) {
    u32 a = x, b = y;
    int ok = 1;
    while (ok && ek(a) == APP) {
      ok = def_eq(E(a)[2], E(b)[2]);
      a = E(a)[1];
      b = E(b)[1];
    }
    if (ok) return 1;
  }
  cput(C_CONGR, lo, hi, 1);
  return -1;
}

/* lazy delta reduction; -1 leaves the unfolded pair in *px, *py */
static int lazy_delta(u32 *px, u32 *py) {
  u32 x = *px, y = *py;
  for (;;) {
    int r = delta_try_nat(x, y);
    if (r >= 0) return r;
    u32 xn = 0, xk = 0, xh = 0, yn = 0, yk = 0, yh = 0;
    int dx = applied_def(x, &xn, &xk, &xh), dy = applied_def(y, &yn, &yk, &yh);
    if (!dx && !dy) {
      *px = x;
      *py = y;
      return -1;
    }
    if (dx && !dy) {
      u32 y2 = try_unfold_proj_app(y);
      if (y2 != NONE)
        y = y2;
      else
        x = delta(x);
    } else if (!dx && dy) {
      u32 x2 = try_unfold_proj_app(x);
      if (x2 != NONE)
        x = x2;
      else
        y = delta(y);
    } else if (hint_lt(xk, xh, yk, yh)) {
      y = delta(y);
    } else if (hint_lt(yk, yh, xk, xh)) {
      x = delta(x);
    } else {
      if (try_eq_const_app(x, xn, xk, xh, y, yn, yk, yh) == 1) return 1;
      x = delta(x);
      y = delta(y);
    }
    r = quick_eq(x, y);
    if (r >= 0) return r;
  }
}

static int eq_const(u32 x, u32 y) {
  return ek(x) == CONST && ek(y) == CONST && E(x)[1] == E(y)[1] && lvls_eq_antisymm(E(x)[2], E(y)[2]);
}
static int eq_fvar(u32 x, u32 y) { return ek(x) == FVAR && x == y; }
static int eq_proj(u32 x, u32 y) {
  if (ek(x) != PROJ || ek(y) != PROJ) return 0;
  const u32 *X = E(x), *Y = E(y);
  if (X[1] != Y[1] || X[2] != Y[2]) return 0;
  u32 a = X[3], b = Y[3];
  int r = lazy_delta(&a, &b);
  if (r >= 0) return r;
  u32 ai = reduce_proj_core(X[1], X[2], a), bi = reduce_proj_core(X[1], X[2], b);
  if (ai != NONE && bi != NONE) return def_eq(ai, bi);
  return def_eq(a, b);
}

static int eq_app(u32 x, u32 y) {
  if (ek(x) != APP || ek(y) != APP || app_nargs(x) != app_nargs(y)) return 0;
  u32 base = K.sp;
  u32 fx = push_args(x), n = K.sp - base;
  u32 fy = push_args(y);
  int ok = 1;
  for (u32 i = 0; i < n && ok; i++) ok = def_eq(K.stk[base + i], K.stk[base + n + i]);
  if (ok) ok = def_eq(fx, fy);
  K.sp = base;
  return ok;
}

static int try_eta_aux(u32 x, u32 y) {
  if (ek(x) != LAM || ek(y) == LAM) return 0;
  u32 yt = whnf(infer(y, 0));
  if (ek(yt) != PI) return 0;
  const u32 *T = E(yt);
  return def_eq(x, mk_bind(LAM, T[1], (T[0] >> 4) & 3u, T[2], mk_app(y, mk_bvar(0))));
}
static int try_eta(u32 x, u32 y) { return try_eta_aux(x, y) || try_eta_aux(y, x); }

static int try_eta_struct_aux(u32 x, u32 y) {
  u32 base = K.sp;
  int r = 0;
  u32 f = push_args(y), n = K.sp - base;
  if (ek(f) == CONST && ckind(E(f)[1]) == K_CTOR) {
    const u32 *c = crec(E(f)[1]);
    u32 np = c[5], nf = c[6], I = c[3];
    if (n == np + nf && is_struct_like(I) && def_eq(infer(x, 0), infer(y, 0))) {
      r = 1;
      for (u32 i = np; i < n && r; i++) r = def_eq(mk_proj(I, i - np, x), K.stk[base + i]);
    }
  }
  K.sp = base;
  return r;
}
static int try_eta_struct(u32 x, u32 y) { return try_eta_struct_aux(x, y) || try_eta_struct_aux(y, x); }

static int try_str_aux(u32 x, u32 y) {
  if (ek(x) != LITSTR || ek(y) != APP || !is_const_n(E(y)[1], K.B[B_String_ofList])) return 0;
  u32 c = str_lit_to_ctor_reducing(x);
  return c != NONE && def_eq(c, y);
}
static int try_str_lit(u32 x, u32 y) { return try_str_aux(x, y) || try_str_aux(y, x); }

static int eq_unit(u32 x, u32 y) {
  u32 xt = whnf(infer(x, 0));
  u32 f = app_fn(xt);
  if (ek(f) != CONST || !is_struct_like(E(f)[1])) return 0;
  u32 c0 = LST(crec(E(f)[1])[6])[1];
  if (ckind(c0) != K_CTOR || crec(c0)[6] != 0) return 0;
  return def_eq(xt, infer(y, 0));
}

static int def_eq(u32 x, u32 y) {
  int q = quick_eq(x, y);
  if (q >= 0) return q;
  u32 fk = y | ((u32)K.eager << 31);
  if (cget(C_FAIL, x, fk, 0)) return 0;
  tick();
  u32 xn = whnf_core(x, 1), yn = whnf_core(y, 1);
  if ((!hasfv(xn) || K.eager) && is_bool_true(yn) && is_bool_true(whnf(xn))) return 1;
  q = quick_eq(xn, yn);
  if (q >= 0) return q;
  int r = proof_irrel(xn, yn);
  if (r < 0) {
    u32 a = xn, b = yn;
    r = lazy_delta(&a, &b);
    if (r < 0) {
      if (eq_const(a, b) || eq_fvar(a, b) || eq_proj(a, b))
        r = 1;
      else {
        u32 a2 = whnf_core(a, 0), b2 = whnf_core(b, 0);
        if (a2 != a || b2 != b)
          r = def_eq(a2, b2);
        else
          r = eq_app(a, b) || try_eta(a, b) || try_eta_struct(a, b) || try_str_lit(a, b) || eq_unit(a, b);
      }
    }
  }
  if (r) {
    u32 lo = x < y ? x : y;
    cput(C_EQ, lo, x ^ y ^ lo, 1);
  } else
    cput(C_FAIL, x, fk, 1);
  return r;
}
