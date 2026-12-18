/* lk_ind.inc: inductive declarations and quotients.
 *
 * An inductive record is checked the way Lean's kernel adds it (environment::add_inductive):
 * nested occurrences are first replaced by auxiliary types (elim_nested_inductive), the extended
 * block is checked (types, constructors, positivity, universes), the elimination universe and the
 * K flag are decided, and the recursors and their computation rules are derived. Auxiliary types
 * are then restored to the nested applications they stand for, and every exported recursor must
 * match a derived one: same metadata, a definitionally equal type, and definitionally equal rules.
 * The kernel never takes a recursor rule on trust; while the block is being compared, the
 * environment holds the derived recursors, and the exported ones replace them only once equal. */

/* ------------------------------------------------------------------ environment updates, undone on reject */

static void env_set(u32 n, u32 w0, u32 rec, u32 decl1) {
  if (K.nundo >= UNDO_CAP) reject("resource", NONE);
  u32 *u = K.undo + 7 * K.nundo++, *e = ENV(n);
  u[0] = n;
  for (u32 i = 0; i < ENVW; i++) u[1 + i] = e[i];
  e[0] = w0;
  e[1] = rec;
  e[3] = decl1;
  e[4] = 0;
}
static void env_undo(void) {
  while (K.nundo) {
    u32 *u = K.undo + 7 * --K.nundo, *e = ENV(u[0]);
    for (u32 i = 0; i < ENVW; i++) e[i] = u[1 + i];
  }
}
static void need_fresh(u32 n) {
  if (ckind(n) != K_NONE) reject("already_declared", NONE);
}

static int lists_eq(u32 a, u32 b) {
  if (a == b) return 1;
  const u32 *A = LST(a), *B = LST(b);
  if (A[0] != B[0]) return 0;
  for (u32 i = 0; i < A[0]; i++)
    if (A[1 + i] != B[1 + i]) return 0;
  return 1;
}
static void lps_nodup(u32 lps) {
  const u32 *L = LST(lps);
  for (u32 i = 0; i < L[0]; i++)
    for (u32 j = 0; j < i; j++)
      if (L[1 + i] == L[1 + j]) reject("duplicate_univ_param", NONE);
}
static void closed(u32 e) {
  if (lbr(e)) reject("loose_bvar", e);
}
static u32 pis(u32 t) {
  u32 n = 0;
  while (ek(t) == PI) {
    t = E(t)[3];
    n++;
  }
  return n;
}
/* the levels [p0, p1, ...] of a list of level parameter names */
static u32 param_levels(u32 lps) {
  const u32 *L = LST(lps);
  u32 b = K.sp2;
  for (u32 i = 0; i < L[0]; i++) spush2(lparam(L[1 + i]));
  u32 r = list_hc(L[0], K.stk2 + b);
  K.sp2 = b;
  return r;
}
/* t.rec (i = 0) or t.rec_i, or NONE if the file has no such name */
static u32 rec_name(u32 t, u32 i) {
  char b[16] = {'r', 'e', 'c', '_'};
  u32 len = 3;
  if (i) {
    char dg[10];
    u32 k = 0;
    while (i) {
      dg[k++] = (char)('0' + i % 10u);
      i /= 10u;
    }
    len = 4;
    while (k) b[len++] = dg[--k];
  }
  return name_find(t, b, len);
}
/* the inductive type of a recursor's major premise: the head of the type of binder n */
static u32 major_induct(u32 t, u32 n) {
  for (u32 i = 0; i < n; i++) {
    if (ek(t) != PI) reject("rec_shape", t);
    t = E(t)[3];
  }
  if (ek(t) != PI) reject("rec_shape", t);
  u32 f = app_fn(E(t)[2]);
  if (ek(f) != CONST) reject("rec_shape", t);
  return E(f)[1];
}

/* ------------------------------------------------------------------ the block being checked */

static struct {
  u32 d, nt0, nt, nc0, nc, np, lps, lvls, rlvls, rlev, elim;
  int unsafe_, kt;
  u32 *tn, *tt, *tc0, *tnc, *tni, *tix, *tkey, *tmaj, *tmot, *trec, *trr; /* per type (arena) */
  u32 *cn, *ct, *co, *ci, *cmin, *cnf, *crr;                              /* per constructor (arena) */
  u32 *P, *Q, *ix, nix;
} IB;

static int ind_occ(u32 e) { return find_const(e, IB.tn, IB.nt); }

/* t is `T_k Q is` with the block's levels, the parameters Q, and no block type inside the indices */
static int ind_app_ok(u32 t, u32 k) {
  u32 base = K.sp;
  int ok = 0;
  u32 f = push_args(t), n = K.sp - base;
  if (ek(f) == CONST && E(f)[1] == IB.tn[k] && n == IB.np + IB.tni[k] && lvls_eq_antisymm(E(f)[2], IB.lvls)) {
    ok = 1;
    for (u32 i = 0; i < IB.np && ok; i++) ok = K.stk[base + i] == IB.Q[i];
    for (u32 i = IB.np; i < n && ok; i++) ok = !ind_occ(K.stk[base + i]);
  }
  K.sp = base;
  return ok;
}
static u32 ind_which(u32 t) {
  for (u32 k = 0; k < IB.nt; k++)
    if (ind_app_ok(t, k)) return k;
  return NONE;
}
/* push the indices of the valid application t, return its type */
static u32 ind_indices(u32 t, u32 at) {
  u32 k = ind_which(t);
  if (k == NONE) reject("ind_app", at);
  u32 base = K.sp;
  push_args(t);
  u32 n = K.sp - base;
  for (u32 i = IB.np; i < n; i++) K.stk[base + i - IB.np] = K.stk[base + i];
  K.sp = base + n - IB.np;
  return k;
}

static void ind_positive(u32 t, u32 at) {
  for (;;) {
    t = whnf(t);
    if (!ind_occ(t)) return;
    if (ek(t) == PI) {
      const u32 *X = E(t);
      if (ind_occ(X[2])) reject("non_positive", at);
      t = inst1(X[3], mk_fvar(X[1], ebi(t), X[2], NONE));
      continue;
    }
    if (ind_which(t) == NONE) reject("non_valid_occurrence", at);
    return;
  }
}

static int ind_rec_arg(u32 t) {
  t = whnf(t);
  while (ek(t) == PI) {
    const u32 *X = E(t);
    t = whnf(inst1(X[3], mk_fvar(X[1], ebi(t), X[2], NONE)));
  }
  return ind_which(t) != NONE;
}

/* ------------------------------------------------------------------ nested inductives */

/* strip n binders of the Pi type e and instantiate them with a[0..n) */
static u32 inst_params(u32 e, u32 n, const u32 *a, u32 at) {
  for (u32 i = 0; i < n; i++) {
    if (ek(e) != PI) reject("nested_params", at);
    e = E(e)[3];
  }
  return inst_rev(e, n, a);
}
/* constructor-local parameters As := the block's P */
static u32 to_P(u32 e, const u32 *As) { return inst_rev(abstr(e, IB.np, As), IB.np, IB.P); }
static u32 aux_app(u32 k, const u32 *As, u32 n, const u32 *rest) {
  return mk_apps(mk_apps(mk_const(IB.tn[k], IB.lvls), IB.np, As), n, rest);
}

/* if e is a nested occurrence `I Ds is` (Ds mentioning the block), return `auxI As is`,
   creating the auxiliary types for I's whole mutual block on first sight */
static u32 nest_if(u32 e, const u32 *As) {
  u32 fn = app_fn(e);
  if (ek(fn) != CONST || ckind(E(fn)[1]) != K_IND) return NONE;
  u32 J0 = E(fn)[1];
  const u32 *IR = crec(J0);
  u32 inp = IR[3], nargs = app_nargs(e);
  if (inp > nargs) return NONE;
  u32 base = K.sp;
  push_args(e);
  const u32 *a = K.stk + base;
  int nested = 0, loose = 0;
  for (u32 i = 0; i < inp; i++) {
    if (lbr(a[i])) loose = 1;
    if (ind_occ(a[i])) nested = 1;
  }
  if (!nested) {
    K.sp = base;
    return NONE;
  }
  if (loose) reject("nested_bound_param", e);
  u32 lv = E(fn)[2], r = NONE;
  u32 key = to_P(mk_apps(fn, inp, a), As);
  for (u32 k = IB.nt0; k < IB.nt; k++)
    if (alpha_eq(IB.tkey[k], key)) {
      r = aux_app(k, As, nargs - inp, a + inp);
      K.sp = base;
      return r;
    }
  const u32 *all = LST(IR[5]);
  for (u32 j = 0; j < all[0]; j++) {
    u32 J = all[1 + j];
    if (ckind(J) != K_IND) reject("nested_bad", e);
    const u32 *JR = crec(J);
    if (LST(JR[1])[0] != LST(lv)[0] || JR[3] != inp) reject("nested_bad", e);
    if (IB.nt >= MAXT) reject("resource", e);
    u32 k = IB.nt++;
    IB.tn[k] = fresh_name();
    IB.tkey[k] = to_P(mk_apps(mk_const(J, lv), inp, a), As);
    IB.tt[k] = mk_binds(PI, IB.np, As, inst_params(inst_lps(JR[2], JR[1], lv), inp, a, e));
    if (J == J0) r = aux_app(k, As, nargs - inp, a + inp);
    const u32 *cs = LST(JR[6]);
    IB.tc0[k] = IB.nc;
    IB.tnc[k] = cs[0];
    for (u32 i = 0; i < cs[0]; i++) {
      u32 jc = cs[1 + i];
      if (ckind(jc) != K_CTOR) reject("nested_bad", e);
      const u32 *CR = crec(jc);
      if (IB.nc >= MAXC) reject("resource", e);
      u32 c = IB.nc++;
      IB.cn[c] = fresh_name();
      IB.co[c] = jc;
      IB.ci[c] = k;
      IB.crr[c] = NONE;
      IB.ct[c] = mk_binds(PI, IB.np, As, inst_params(inst_lps(CR[2], CR[1], lv), inp, a, e));
    }
  }
  if (r == NONE) reject("nested_bad", e);
  K.sp = base;
  return r;
}

static u32 nest_go(u32 e, const u32 *As, u32 ep) {
  u32 k = ek(e), r;
  switch (k) {
  case APP:
  case LAM:
  case PI:
  case LET:
  case MDATA:
  case PROJ: break;
  default: return e;
  }
  if (mget(ep, e, 0, &r)) return r;
  if (k == APP && (r = nest_if(e, As)) != NONE) {
    mput(ep, e, 0, r);
    return r;
  }
  const u32 *X = E(e);
  switch (k) {
  case APP: r = mk_app(nest_go(X[1], As, ep), nest_go(X[2], As, ep)); break;
  case LAM:
  case PI: r = mk_bind(k, X[1], (X[0] >> 4) & 3u, nest_go(X[2], As, ep), nest_go(X[3], As, ep)); break;
  case LET: r = mk_let(X[1], nest_go(X[2], As, ep), nest_go(X[3], As, ep), nest_go(X[4], As, ep), (X[0] >> 7) & 1u); break;
  case MDATA: r = mk_mdata(nest_go(X[1], As, ep), X[2]); break;
  default: r = mk_proj(X[1], X[2], nest_go(X[3], As, ep)); break;
  }
  mput(ep, e, 0, r);
  return r;
}

/* replace every nested occurrence in every constructor, auxiliary constructors included */
static void nest_elim(void) {
  u32 t = IB.tt[0];
  for (u32 i = 0; i < IB.np; i++) {
    if (ek(t) != PI) reject("nparams", IB.tt[0]);
    const u32 *X = E(t);
    IB.P[i] = mk_fvar(X[1], ebi(t), X[2], NONE);
    t = inst1(X[3], IB.P[i]);
  }
  for (u32 k = 0; k < IB.nt; k++)
    for (u32 c = IB.tc0[k]; c < IB.tc0[k] + IB.tnc[k]; c++) {
      u32 base = K.sp;
      t = IB.ct[c];
      for (u32 i = 0; i < IB.np; i++) {
        if (ek(t) != PI) reject("ctor_params", IB.ct[c]);
        const u32 *X = E(t);
        spush(mk_fvar(X[1], ebi(t), X[2], NONE));
        t = inst1(X[3], K.stk[K.sp - 1]);
      }
      t = nest_go(t, K.stk + base, new_epoch());
      IB.ct[c] = mk_binds(PI, IB.np, K.stk + base, t);
      K.sp = base;
    }
}

/* restore: auxiliary types and constructors back to the nested applications they stand for */
static u32 rest_if(u32 e, const u32 *As) {
  u32 fn = app_fn(e);
  if (ek(fn) != CONST || E(fn)[1] < K.nN) return NONE;
  u32 n = E(fn)[1], k = NONE, c = NONE;
  for (u32 j = IB.nt0; j < IB.nt && k == NONE; j++)
    if (IB.tn[j] == n) k = j;
  for (u32 j = IB.nc0; j < IB.nc && k == NONE; j++)
    if (IB.cn[j] == n) {
      c = j;
      k = IB.ci[j];
    }
  if (k == NONE) return NONE;
  u32 nargs = app_nargs(e);
  if (nargs < IB.np) reject("restore", e);
  u32 base = K.sp;
  push_args(e);
  u32 nested = inst_rev(abstr(IB.tkey[k], IB.np, IB.P), IB.np, As), r;
  if (c == NONE)
    r = mk_apps(nested, nargs - IB.np, K.stk + base + IB.np);
  else {
    u32 b2 = K.sp;
    u32 I = push_args(nested);
    r = mk_apps(mk_apps(mk_const(IB.co[c], E(I)[2]), K.sp - b2, K.stk + b2), nargs - IB.np, K.stk + base + IB.np);
  }
  K.sp = base;
  return r;
}
static u32 rest_go(u32 e, const u32 *As, u32 ep) {
  u32 k = ek(e), r;
  if (k == CONST) {
    r = rest_if(e, As);
    return r == NONE ? e : r;
  }
  switch (k) {
  case APP:
  case LAM:
  case PI:
  case LET:
  case MDATA:
  case PROJ: break;
  default: return e;
  }
  if (mget(ep, e, 0, &r)) return r;
  if (k == APP && (r = rest_if(e, As)) != NONE) {
    mput(ep, e, 0, r);
    return r;
  }
  const u32 *X = E(e);
  switch (k) {
  case APP: r = mk_app(rest_go(X[1], As, ep), rest_go(X[2], As, ep)); break;
  case LAM:
  case PI: r = mk_bind(k, X[1], (X[0] >> 4) & 3u, rest_go(X[2], As, ep), rest_go(X[3], As, ep)); break;
  case LET: r = mk_let(X[1], rest_go(X[2], As, ep), rest_go(X[3], As, ep), rest_go(X[4], As, ep), (X[0] >> 7) & 1u); break;
  case MDATA: r = mk_mdata(rest_go(X[1], As, ep), X[2]); break;
  default: r = mk_proj(X[1], X[2], rest_go(X[3], As, ep)); break;
  }
  mput(ep, e, 0, r);
  return r;
}
static u32 restore(u32 e) {
  if (IB.nt == IB.nt0) return e;
  u32 pi = ek(e) == PI ? PI : LAM, base = K.sp;
  for (u32 i = 0; i < IB.np; i++) {
    u32 k = ek(e);
    if (k != PI && k != LAM) reject("restore", e);
    const u32 *X = E(e);
    spush(mk_fvar(X[1], ebi(e), inst_rev(X[2], i, K.stk + base), NONE));
    e = X[3];
  }
  e = rest_go(inst_rev(e, IB.np, K.stk + base), K.stk + base, new_epoch());
  e = mk_binds(pi, IB.np, K.stk + base, e);
  K.sp = base;
  return e;
}

/* ------------------------------------------------------------------ Lean's add_inductive_fn steps */

static void check_types(void) {
  for (u32 k = 0; k < IB.nt; k++) {
    u32 t = whnf(IB.tt[k]), i = 0;
    IB.tix[k] = IB.nix;
    while (ek(t) == PI) {
      const u32 *X = E(t);
      if (i < IB.np) {
        if (k == 0)
          IB.Q[i] = mk_fvar(X[1], ebi(t), X[2], NONE);
        else if (!def_eq(X[2], E(IB.Q[i])[2]))
          reject("param_mismatch", IB.tt[k]);
        t = inst1(X[3], IB.Q[i]);
        i++;
      } else {
        if (IB.nix >= MAXIX) reject("resource", NONE);
        u32 fv = mk_fvar(X[1], ebi(t), X[2], NONE);
        IB.ix[IB.nix++] = fv;
        t = inst1(X[3], fv);
      }
      t = whnf(t);
    }
    if (i != IB.np) reject("nparams", IB.tt[k]);
    IB.tni[k] = IB.nix - IB.tix[k];
    u32 l = ensure_sort(t, IB.tt[k]);
    if (k == 0)
      IB.rlev = l;
    else if (!leq_antisymm(l, IB.rlev))
      reject("universe_mismatch", IB.tt[k]);
  }
}

static void check_ctor(u32 c) {
  u32 t = IB.ct[c], k = IB.ci[c], i = 0;
  ensure_sort(infer(t, 1), t);
  while (ek(t) == PI) {
    const u32 *X = E(t);
    if (i < IB.np) {
      if (!def_eq(X[2], E(IB.Q[i])[2])) reject("ctor_param_mismatch", IB.ct[c]);
      t = inst1(X[3], IB.Q[i]);
    } else {
      u32 s = ensure_sort(infer(X[2], 0), X[2]);
      if (!(lis_zero(IB.rlev) || lleq(s, IB.rlev))) reject("ctor_universe", IB.ct[c]);
      if (!IB.unsafe_) ind_positive(X[2], IB.ct[c]);
      t = inst1(X[3], mk_fvar(X[1], ebi(t), X[2], NONE));
    }
    i++;
  }
  if (!ind_app_ok(t, k)) reject("ctor_result", IB.ct[c]);
}

/* the recursor can only eliminate into Prop */
static int elim_only_prop(void) {
  if (lis_nonzero(IB.rlev)) return 0;
  if (IB.nt > 1 || IB.tnc[0] > 1) return 1;
  if (IB.tnc[0] == 0) return 0;
  u32 t = IB.ct[IB.tc0[0]], i = 0, base = K.sp;
  while (ek(t) == PI) {
    const u32 *X = E(t);
    u32 fv = mk_fvar(X[1], ebi(t), X[2], NONE);
    if (i >= IB.np && !lis_zero(ensure_sort(infer(X[2], 0), X[2]))) spush(fv);
    t = inst1(X[3], fv);
    i++;
  }
  u32 n = K.sp - base, b2 = K.sp;
  push_args(t);
  u32 na = K.sp - b2;
  int r = 0;
  for (u32 j = 0; j < n && !r; j++) {
    int found = 0;
    for (u32 q = 0; q < na && !found; q++) found = K.stk[b2 + q] == K.stk[base + j];
    r = !found;
  }
  K.sp = base;
  return r;
}

/* push the fields of constructor c as fresh fvars, then its recursive fields; return the result type */
static u32 ctor_fields(u32 c, u32 *nf, u32 *nrec) {
  u32 t = IB.ct[c], i = 0, base = K.sp;
  while (ek(t) == PI) {
    const u32 *X = E(t);
    if (i < IB.np)
      t = inst1(X[3], IB.Q[i]);
    else {
      u32 fv = mk_fvar(X[1], ebi(t), X[2], NONE);
      spush(fv);
      t = inst1(X[3], fv);
    }
    i++;
  }
  *nf = K.sp - base;
  for (u32 j = 0; j < *nf; j++)
    if (ind_rec_arg(E(K.stk[base + j])[2])) spush(K.stk[base + j]);
  *nrec = K.sp - base - *nf;
  return t;
}
/* the telescope xs of a recursive field u (pushed), and its target's type index; indices pushed after xs */
static u32 rec_field(u32 u, u32 *nx, u32 *b4) {
  u32 t = whnf(E(u)[2]), b3 = K.sp;
  while (ek(t) == PI) {
    const u32 *X = E(t);
    u32 x = mk_fvar(X[1], ebi(t), X[2], NONE);
    spush(x);
    t = whnf(inst1(X[3], x));
  }
  *nx = K.sp - b3;
  *b4 = K.sp;
  return ind_indices(t, u);
}

static u32 minor_type(u32 c) {
  u32 base = K.sp, nf, nrec;
  u32 t = ctor_fields(c, &nf, &nrec);
  const u32 *bu = K.stk + base, *u = bu + nf;
  u32 b2 = K.sp;
  u32 it = ind_indices(t, IB.ct[c]);
  u32 capp = mk_app(mk_apps(IB.tmot[it], K.sp - b2, K.stk + b2),
                    mk_apps(mk_apps(mk_const(IB.cn[c], IB.lvls), IB.np, IB.Q), nf, bu));
  K.sp = b2;
  for (u32 j = 0; j < nrec; j++) {
    u32 b3 = K.sp, nx, b4;
    u32 it2 = rec_field(u[j], &nx, &b4);
    u32 c2 = mk_app(mk_apps(IB.tmot[it2], K.sp - b4, K.stk + b4), mk_apps(u[j], nx, K.stk + b3));
    K.sp = b4;
    u32 vt = mk_binds(PI, nx, K.stk + b3, c2);
    K.sp = b3;
    spush(mk_fvar(0, 0, vt, NONE));
  }
  u32 r = mk_binds(PI, nf, bu, mk_binds(PI, nrec, K.stk + b2, capp));
  K.sp = base;
  return r;
}

static u32 rule_rhs(u32 c) {
  u32 base = K.sp, nf, nrec;
  ctor_fields(c, &nf, &nrec);
  const u32 *bu = K.stk + base, *u = bu + nf;
  u32 b2 = K.sp;
  for (u32 j = 0; j < nrec; j++) {
    u32 b3 = K.sp, nx, b4;
    u32 it2 = rec_field(u[j], &nx, &b4);
    u32 ra = mk_const(IB.trec[it2], IB.rlvls);
    ra = mk_apps(ra, IB.np, IB.Q);
    ra = mk_apps(ra, IB.nt, IB.tmot);
    ra = mk_apps(ra, IB.nc, IB.cmin);
    ra = mk_apps(ra, K.sp - b4, K.stk + b4);
    ra = mk_app(ra, mk_apps(u[j], nx, K.stk + b3));
    K.sp = b4;
    u32 v = mk_binds(LAM, nx, K.stk + b3, ra);
    K.sp = b3;
    spush(v);
  }
  u32 e = mk_apps(mk_apps(IB.cmin[c], nf, bu), nrec, K.stk + b2);
  K.sp = b2;
  u32 b5 = K.sp;
  for (u32 i = 0; i < IB.np; i++) spush(IB.Q[i]);
  for (u32 i = 0; i < IB.nt; i++) spush(IB.tmot[i]);
  for (u32 i = 0; i < IB.nc; i++) spush(IB.cmin[i]);
  for (u32 i = 0; i < nf; i++) spush(K.stk[base + i]);
  u32 r = mk_binds(LAM, K.sp - b5, K.stk + b5, e);
  K.sp = base;
  return r;
}

static u32 rec_type(u32 k) {
  u32 b = K.sp;
  for (u32 i = 0; i < IB.np; i++) spush(IB.Q[i]);
  for (u32 i = 0; i < IB.nt; i++) spush(IB.tmot[i]);
  for (u32 i = 0; i < IB.nc; i++) spush(IB.cmin[i]);
  for (u32 i = 0; i < IB.tni[k]; i++) spush(IB.ix[IB.tix[k] + i]);
  spush(IB.tmaj[k]);
  u32 capp = mk_app(mk_apps(IB.tmot[k], IB.tni[k], IB.ix + IB.tix[k]), IB.tmaj[k]);
  u32 r = mk_binds(PI, K.sp - b, K.stk + b, capp);
  K.sp = b;
  return r;
}

/* ------------------------------------------------------------------ the inductive record */

static void check_ind(u32 d, u32 dref) {
  const u32 *D = K.fb + (dref >> 2);
  u32 nt = D[1], nc = D[2], nr = D[3];
  const u32 *TY = D + 4, *CTR = TY + 9 * nt, *RC = CTR + 8 * nc;
  u32 cbase = dref + 16 + 36 * nt, rbase = cbase + 32 * nc;
  if (!nt) reject("empty_inductive", NONE);
  if (nt > MAXT || nc > MAXC) reject("resource", NONE);
  IB.d = d;
  IB.nt0 = IB.nt = nt;
  IB.np = TY[3];
  IB.lps = TY[1];
  IB.unsafe_ = (int)((TY[8] >> 1) & 1u);
  u32 uf = IB.unsafe_ ? F_UNSAFE : 0;
  K.cur_lps = IB.lps;
  K.safety = IB.unsafe_ ? UNSAFE : SAFE;
  lps_nodup(IB.lps);
  IB.lvls = param_levels(IB.lps);
  u32 **tarr[] = {&IB.tn, &IB.tt, &IB.tc0, &IB.tnc, &IB.tni, &IB.tix, &IB.tkey, &IB.tmaj, &IB.tmot, &IB.trec, &IB.trr};
  for (u32 i = 0; i < sizeof tarr / sizeof tarr[0]; i++) *tarr[i] = abal(MAXT);
  IB.cn = abal(MAXC);
  IB.ct = abal(MAXC);
  IB.co = abal(MAXC);
  IB.ci = abal(MAXC);
  IB.cmin = abal(MAXC);
  IB.cnf = abal(MAXC);
  IB.crr = abal(MAXC);
  IB.ix = abal(MAXIX);
  IB.nix = 0;

  /* the records' shared metadata */
  for (u32 k = 0; k < nt; k++) {
    const u32 *T = TY + 9 * k;
    if (!lists_eq(T[1], IB.lps) || T[3] != IB.np || ((T[8] >> 1) & 1u) != (u32)IB.unsafe_) reject("ind_header", T[2]);
    const u32 *A = LST(T[5]);
    if (A[0] != nt) reject("ind_all", NONE);
    for (u32 i = 0; i < nt; i++)
      if (A[1 + i] != TY[9 * i]) reject("ind_all", NONE);
    need_fresh(T[0]);
    closed(T[2]);
    IB.tn[k] = T[0];
    IB.tt[k] = T[2];
    IB.tkey[k] = NONE;
  }
  IB.nc = 0;
  for (u32 k = 0; k < nt; k++) {
    const u32 *CL = LST(TY[9 * k + 6]);
    IB.tc0[k] = IB.nc;
    IB.tnc[k] = CL[0];
    for (u32 i = 0; i < CL[0]; i++) {
      u32 j = 0;
      while (j < nc && CTR[8 * j] != CL[1 + i]) j++;
      if (j == nc || IB.nc >= nc) reject("ctor_list", NONE);
      const u32 *C = CTR + 8 * j;
      if (C[3] != IB.tn[k] || C[4] != i || C[5] != IB.np || C[7] != (u32)IB.unsafe_ || !lists_eq(C[1], IB.lps))
        reject("ctor_header", C[2]);
      closed(C[2]);
      u32 c = IB.nc++;
      IB.cn[c] = C[0];
      IB.ct[c] = C[2];
      IB.co[c] = C[0];
      IB.ci[c] = k;
      IB.crr[c] = cbase + 32 * j;
    }
  }
  if (IB.nc != nc) reject("ctor_list", NONE);
  IB.nc0 = nc;

  /* the types are well formed (in the environment without the block) */
  for (u32 k = 0; k < nt; k++) ensure_sort(infer(IB.tt[k], 1), IB.tt[k]);

  /* nested occurrences become auxiliary types */
  IB.P = abal(IB.np + 1);
  IB.Q = abal(IB.np + 1);
  nest_elim();
  for (u32 k = nt; k < IB.nt; k++) ensure_sort(infer(IB.tt[k], 1), IB.tt[k]);
  check_types();

  /* recursive and reflexive, over the extended block */
  u32 isrec = 0, isrefl = 0;
  for (u32 c = 0; c < IB.nc; c++)
    for (u32 t = IB.ct[c]; ek(t) == PI; t = E(t)[3]) {
      u32 dm = E(t)[2];
      if (ind_occ(dm)) {
        isrec = 1;
        if (ek(dm) == PI) isrefl = 1;
      }
    }
  u32 tflags = isrec | (u32)IB.unsafe_ << 1 | isrefl << 2;

  /* declare the types */
  u32 *allx = abal(IB.nt + 1);
  allx[0] = IB.nt;
  for (u32 k = 0; k < IB.nt; k++) allx[1 + k] = IB.tn[k];
  for (u32 k = 0; k < IB.nt; k++) {
    need_fresh(IB.tn[k]);
    if (k < nt) {
      const u32 *T = TY + 9 * k;
      if (T[4] != IB.tni[k] || T[7] != IB.nt - nt || T[8] != tflags) reject("ind_metadata", T[2]);
      env_set(IB.tn[k], K_IND | uf, dref + 16 + 36 * k, d + 1);
    } else {
      u32 *cl = abal(IB.tnc[k] + 1), *r = abal(9);
      cl[0] = IB.tnc[k];
      for (u32 i = 0; i < IB.tnc[k]; i++) cl[1 + i] = IB.cn[IB.tc0[k] + i];
      r[0] = IB.tn[k];
      r[1] = IB.lps;
      r[2] = IB.tt[k];
      r[3] = IB.np;
      r[4] = IB.tni[k];
      r[5] = aref(allx);
      r[6] = aref(cl);
      r[7] = 0;
      r[8] = tflags;
      env_set(IB.tn[k], K_IND | uf, aref(r), 0);
    }
  }

  /* constructors */
  for (u32 c = 0; c < IB.nc; c++) check_ctor(c);
  for (u32 c = 0; c < IB.nc; c++) {
    u32 np = pis(IB.ct[c]);
    if (np < IB.np) reject("ctor_params", IB.ct[c]);
    IB.cnf[c] = np - IB.np;
    need_fresh(IB.cn[c]);
    if (c < nc) {
      if (LST(IB.crr[c])[6] != IB.cnf[c]) reject("ctor_metadata", IB.ct[c]);
      env_set(IB.cn[c], K_CTOR | uf, IB.crr[c], d + 1);
    } else {
      u32 k = IB.ci[c], *r = abal(8);
      r[0] = IB.cn[c];
      r[1] = IB.lps;
      r[2] = IB.ct[c];
      r[3] = IB.tn[k];
      r[4] = c - IB.tc0[k];
      r[5] = IB.np;
      r[6] = IB.cnf[c];
      r[7] = (u32)IB.unsafe_;
      env_set(IB.cn[c], K_CTOR | uf, aref(r), 0);
    }
  }

  /* the exported recursors, by name */
  if (nr != IB.nt) reject("rec_count", NONE);
  for (u32 k = 0; k < IB.nt; k++) {
    u32 n = k < nt ? rec_name(IB.tn[k], 0) : rec_name(IB.tn[0], k - nt + 1), j = 0;
    if (n == NONE) reject("rec_missing", NONE);
    while (j < nr && RC[10 * j] != n) j++;
    if (j == nr) reject("rec_missing", NONE);
    for (u32 q = 0; q < k; q++)
      if (IB.trec[q] == n) reject("rec_duplicate", NONE);
    IB.trec[k] = n;
    IB.trr[k] = rbase + 40 * j;
  }

  /* elimination universe: the exported recursors carry its parameter name first */
  const u32 *R0 = LST(IB.trr[0]);
  const u32 *RL = LST(R0[1]), *BL = LST(IB.lps);
  int large = !elim_only_prop();
  if (large) {
    if (RL[0] != BL[0] + 1 || list_has(IB.lps, RL[1])) reject("rec_univ", NONE);
    for (u32 i = 0; i < BL[0]; i++)
      if (RL[2 + i] != BL[1 + i]) reject("rec_univ", NONE);
    IB.elim = lparam(RL[1]);
    u32 b = K.sp2;
    spush2(IB.elim);
    for (u32 i = 0; i < BL[0]; i++) spush2(LST(IB.lvls)[1 + i]);
    IB.rlvls = list_hc(BL[0] + 1, K.stk2 + b);
    K.sp2 = b;
  } else {
    if (!lists_eq(R0[1], IB.lps)) reject("rec_univ", NONE);
    IB.elim = 0;
    IB.rlvls = IB.lvls;
  }
  for (u32 k = 0; k < IB.nt; k++) {
    lps_nodup(LST(IB.trr[k])[1]);
    if (!lists_eq(LST(IB.trr[k])[1], R0[1])) reject("rec_univ", NONE);
  }
  IB.kt = IB.nt == 1 && lis_zero(IB.rlev) && IB.tnc[0] == 1 && pis(IB.ct[IB.tc0[0]]) == IB.np;

  /* majors, motives, minors */
  for (u32 k = 0; k < IB.nt; k++) {
    u32 ty = mk_apps(mk_apps(mk_const(IB.tn[k], IB.lvls), IB.np, IB.Q), IB.tni[k], IB.ix + IB.tix[k]);
    IB.tmaj[k] = mk_fvar(0, 0, ty, NONE);
    u32 mt = mk_binds(PI, IB.tni[k], IB.ix + IB.tix[k], mk_binds(PI, 1, &IB.tmaj[k], mk_sort(IB.elim)));
    IB.tmot[k] = mk_fvar(0, 1, mt, NONE);
  }
  for (u32 c = 0; c < IB.nc; c++) IB.cmin[c] = mk_fvar(0, 0, minor_type(c), NONE);

  /* the derived recursors, restored, under the exported names */
  u32 *dty = abal(IB.nt), *drl = abal(IB.nt);
  for (u32 k = 0; k < IB.nt; k++) {
    const u32 *R = LST(IB.trr[k]);
    u32 *rl = abal(1 + 3 * IB.tnc[k]), *rr = abal(10);
    rl[0] = 3 * IB.tnc[k];
    for (u32 j = 0; j < IB.tnc[k]; j++) {
      u32 c = IB.tc0[k] + j;
      rl[1 + 3 * j] = IB.co[c];
      rl[2 + 3 * j] = IB.cnf[c];
      rl[3 + 3 * j] = restore(rule_rhs(c));
    }
    dty[k] = restore(rec_type(k));
    drl[k] = aref(rl);
    rr[0] = IB.trec[k];
    rr[1] = R[1];
    rr[2] = dty[k];
    rr[3] = R[3];
    rr[4] = IB.np;
    rr[5] = IB.tni[k];
    rr[6] = IB.nt;
    rr[7] = IB.nc;
    rr[8] = drl[k];
    rr[9] = (u32)IB.kt | (u32)IB.unsafe_ << 1;
    need_fresh(IB.trec[k]);
    env_set(IB.trec[k], K_REC | uf, aref(rr), d + 1);
    ENV(IB.trec[k])[4] = major_induct(dty[k], IB.np + IB.nt + IB.nc + IB.tni[k]);
  }

  /* every exported recursor equals its derived one */
  for (u32 k = 0; k < IB.nt; k++) {
    const u32 *R = LST(IB.trr[k]), *A = LST(R[3]), *ER = LST(R[8]), *DR = LST(drl[k]);
    if (A[0] != nt) reject("rec_all", R[2]);
    for (u32 i = 0; i < nt; i++)
      if (A[1 + i] != IB.tn[i]) reject("rec_all", R[2]);
    if (R[4] != IB.np || R[5] != IB.tni[k] || R[6] != IB.nt || R[7] != IB.nc || R[9] != ((u32)IB.kt | (u32)IB.unsafe_ << 1))
      reject("rec_metadata", R[2]);
    if (ER[0] != DR[0]) reject("rec_rules", R[2]);
    for (u32 j = 0; j < DR[0]; j += 3)
      if (ER[1 + j] != DR[1 + j] || ER[2 + j] != DR[2 + j]) reject("rec_rules", R[2]);
    K.cur_lps = R[1];
    closed(R[2]);
    ensure_sort(infer(R[2], 1), R[2]);
    if (!def_eq(R[2], dty[k])) reject("rec_type", R[2]);
    if (major_induct(R[2], IB.np + IB.nt + IB.nc + IB.tni[k]) != ENV(IB.trec[k])[4]) reject("rec_major", R[2]);
    for (u32 j = 0; j < DR[0]; j += 3) {
      u32 rhs = ER[3 + j];
      closed(rhs);
      infer(rhs, 1);
      if (!def_eq(rhs, DR[3 + j])) reject("rec_rule", rhs);
    }
  }
  if (IB.nt > nt) {
    K.cur_lps = IB.lps;
    for (u32 c = 0; c < nc; c++)
      if (!def_eq(LST(IB.crr[c])[2], restore(IB.ct[c]))) reject("ctor_restore", LST(IB.crr[c])[2]);
  }

  /* final environment: the exported recursors; the auxiliaries go */
  for (u32 k = 0; k < IB.nt; k++) {
    u32 maj = ENV(IB.trec[k])[4];
    env_set(IB.trec[k], K_REC | uf, IB.trr[k], d + 1);
    ENV(IB.trec[k])[4] = maj;
  }
  for (u32 k = nt; k < IB.nt; k++) env_set(IB.tn[k], 0, 0, 0);
  for (u32 c = nc; c < IB.nc; c++) env_set(IB.cn[c], 0, 0, 0);
}

/* ------------------------------------------------------------------ quotients */

static u32 app2(u32 f, u32 a, u32 b) { return mk_app(mk_app(f, a), b); }

static void check_eq_ind(void) {
  u32 eq = K.B[B_Eq];
  if (eq == NONE || ckind(eq) != K_IND) reject("quot_eq", NONE);
  const u32 *R = crec(eq), *L = LST(R[1]);
  if (L[0] != 1 || R[3] != 2) reject("quot_eq", NONE);
  u32 u = lparam(L[1]);
  u32 ty = mk_pi(mk_sort(u), mk_pi(mk_bvar(0), mk_pi(mk_bvar(1), mk_sort(0))));
  if (!def_eq(R[2], ty)) reject("quot_eq", R[2]);
  const u32 *cs = LST(R[6]);
  if (cs[0] != 1 || cs[1] != K.B[B_Eq_refl] || ckind(cs[1]) != K_CTOR) reject("quot_eq", NONE);
  const u32 *C = crec(cs[1]), *CL = LST(C[1]);
  if (CL[0] != 1) reject("quot_eq", NONE);
  u32 v = lparam(CL[1]);
  u32 cty = mk_pi(mk_sort(v), mk_pi(mk_bvar(0), mk_app(app2(mk_const_l(eq, v), mk_bvar(1), mk_bvar(0)), mk_bvar(0))));
  if (!def_eq(C[2], cty)) reject("quot_eq", C[2]);
}

static void check_quot(u32 d, u32 dref) {
  static const u8 qb[4] = {B_Quot, B_Quot_mk, B_Quot_lift, B_Quot_ind};
  const u32 *R = K.fb + (dref >> 2);
  u32 n = R[1], qk = R[4];
  if (qk > 3 || n != K.B[qb[qk]]) reject("quot_name", NONE);
  need_fresh(n);
  const u32 *L = LST(R[2]);
  if (L[0] != (qk == 2 ? 2u : 1u)) reject("quot_univ", NONE);
  lps_nodup(R[2]);
  K.cur_lps = R[2];
  K.safety = SAFE;
  if (qk >= 1 && ckind(K.B[B_Quot]) != K_QUOT) reject("quot_order", NONE);
  if (qk >= 2 && ckind(K.B[B_Quot_mk]) != K_QUOT) reject("quot_order", NONE);
  closed(R[3]);
  ensure_sort(infer(R[3], 1), R[3]);
  if (qk == 0 || qk == 2) check_eq_ind();
  u32 u = lparam(L[1]), prop = mk_sort(0), su = mk_sort(u);
  u32 rel = mk_pi(mk_bvar(0), mk_pi(mk_bvar(1), prop));
  u32 Q = mk_const_l(K.B[B_Quot], u), ty;
  switch (qk) {
  case 0: ty = mk_pi(su, mk_pi(rel, su)); break;
  case 1: ty = mk_pi(su, mk_pi(rel, mk_pi(mk_bvar(1), app2(Q, mk_bvar(2), mk_bvar(1))))); break;
  case 2: {
    u32 v = lparam(L[2]), eqv = mk_const_l(K.B[B_Eq], v);
    u32 h = mk_pi(mk_bvar(3),
                  mk_pi(mk_bvar(4), mk_pi(app2(mk_bvar(4), mk_bvar(1), mk_bvar(0)),
                                          mk_app(app2(eqv, mk_bvar(4), mk_app(mk_bvar(3), mk_bvar(2))), mk_app(mk_bvar(3), mk_bvar(1))))));
    ty = mk_pi(su, mk_pi(rel, mk_pi(mk_sort(v), mk_pi(mk_pi(mk_bvar(2), mk_bvar(1)),
                                                      mk_pi(h, mk_pi(app2(Q, mk_bvar(4), mk_bvar(3)), mk_bvar(3)))))));
    break;
  }
  default: {
    u32 mk = mk_const_l(K.B[B_Quot_mk], u);
    ty = mk_pi(su, mk_pi(rel, mk_pi(mk_pi(app2(Q, mk_bvar(1), mk_bvar(0)), prop),
                                    mk_pi(mk_pi(mk_bvar(2), mk_app(mk_bvar(1), mk_app(app2(mk, mk_bvar(3), mk_bvar(2)), mk_bvar(0)))),
                                          mk_pi(app2(Q, mk_bvar(3), mk_bvar(2)), mk_app(mk_bvar(2), mk_bvar(0)))))));
  }
  }
  if (!def_eq(R[3], ty)) reject("quot_type", R[3]);
  env_set(n, K_QUOT, dref, d + 1);
}
