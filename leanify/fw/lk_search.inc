/* lk_search.inc: §1 deterministic proof search (search_step) and §4 tactic engine (tactic_step).
 *
 * Finite tactic set: intro, apply, exact, rfl, constructor, cases (Nat/Eq/False/Or/And/Bool),
 * rewrite (forward and <- by named lemma or local hyp).
 * Every candidate proof term is verified by the resident kernel (closed + infer(_, 1) + def_eq)
 * before any verdict is emitted. Untrusted agenda ordering cannot break completeness under pinned
 * fuel thanks to iterative deepening + canonical completion of the tactic permutation. */

enum {
  TAC_RFL = 0,
  TAC_EXACT = 1,
  TAC_INTRO = 2,
  TAC_CONSTRUCTOR = 3,
  TAC_APPLY = 4,
  TAC_CASES = 5,
  TAC_REWRITE = 6,
  NTAC = 7
};

#define SRCH_MAX_HYPS 24u
#define SRCH_MAX_LEMMAS 48u
#define SRCH_MAX_GOALS 16u

typedef struct {
  u32 hyps[SRCH_MAX_HYPS];
  u8 cased[SRCH_MAX_HYPS]; /* prevent repeated cases on same Nat/Eq hyp */
  u32 nh;
} srch_ctx;

typedef struct {
  u32 lemmas[SRCH_MAX_LEMMAS]; /* constant name ids */
  u32 nlem;
  const u32 *ax_mask; /* optional allowed axiom bitset (K.axw words), NULL = allow all */
  u8 order[NTAC];
  u64 fuel;
  u64 steps;
  u32 nm_Eq_rec, nm_Nat_rec, nm_False, nm_False_rec, nm_And, nm_And_rec, nm_Or, nm_Or_rec, nm_Bool_rec;
} srch_cfg;

static srch_cfg *SC;

static void srch_lookup_recs(srch_cfg *sc) {
  sc->nm_Eq_rec = name_path("Eq.rec");
  sc->nm_Nat_rec = name_path("Nat.rec");
  sc->nm_False = name_path("False");
  sc->nm_False_rec = name_path("False.rec");
  sc->nm_And = name_path("And");
  sc->nm_And_rec = name_path("And.rec");
  sc->nm_Or = name_path("Or");
  sc->nm_Or_rec = name_path("Or.rec");
  sc->nm_Bool_rec = name_path("Bool.rec");
}

static int srch_ax_allowed(const u32 *ax_mask, u32 decl_r) {
  if (!ax_mask || !decl_r) return 1;
  const u32 *src = K.axs + (decl_r - 1) * K.axw;
  for (u32 i = 0; i < K.axw; i++)
    if (src[i] & ~ax_mask[i]) return 0;
  return 1;
}

static int srch_expr_ax_allowed(const u32 *ax_mask, u32 e) {
  if (!ax_mask || !K.axw) return 1;
  u32 *bits = abal(K.axw);
  ax_collect_expr(e, bits);
  int ok = 1;
  for (u32 i = 0; i < K.axw; i++)
    if (bits[i] & ~ax_mask[i]) ok = 0;
  return ok;
}

/* Replace occurrences of subterm `pat` (by alpha_eq, or def_eq for closed APP subterms) inside `e`
 * with `rep` (shifted by binder depth). Sets *found = 1 if at least one replacement occurred. */
static u32 subst_subterm_go(u32 e, u32 pat, u32 rep, u32 depth, int *found) {
  if (alpha_eq(e, pat) || (depth == 0 && !lbr(e) && !lbr(pat) && ek(e) == APP && ek(pat) == APP && def_eq(e, pat))) {
    *found = 1;
    return lift(rep, depth);
  }
  const u32 *X = E(e);
  u32 k = X[0] & 15u;
  switch (k) {
  case APP: {
    u32 f = subst_subterm_go(X[1], pat, rep, depth, found);
    u32 a = subst_subterm_go(X[2], pat, rep, depth, found);
    return (f == X[1] && a == X[2]) ? e : mk_app(f, a);
  }
  case LAM:
  case PI: {
    u32 t = subst_subterm_go(X[2], pat, rep, depth, found);
    u32 b = subst_subterm_go(X[3], pat, rep, depth + 1, found);
    return (t == X[2] && b == X[3]) ? e : mk_bind(k, X[1], (X[0] >> 4) & 3u, t, b);
  }
  case LET: {
    u32 t = subst_subterm_go(X[2], pat, rep, depth, found);
    u32 v = subst_subterm_go(X[3], pat, rep, depth, found);
    u32 b = subst_subterm_go(X[4], pat, rep, depth + 1, found);
    return (t == X[2] && v == X[3] && b == X[4]) ? e : mk_let(X[1], t, v, b, (X[0] >> 7) & 1u);
  }
  case PROJ: {
    u32 s = subst_subterm_go(X[3], pat, rep, depth, found);
    return s == X[3] ? e : mk_proj(X[1], X[2], s);
  }
  case MDATA:
    return subst_subterm_go(X[1], pat, rep, depth, found);
  default:
    return e;
  }
}

/* Compact trail-based metavariable snapshot (20 bytes on stack, zero K.ab rewinding) */
typedef struct {
  u32 mv_n, lmv_n, lc_n, mv_tn, lmv_tn;
} elab_snap;

static void elab_save(elab_snap *s) {
  s->mv_n = EC->mv_n;
  s->lmv_n = EC->lmv_n;
  s->lc_n = EC->lc_n;
  s->mv_tn = EC->mv_trail_n;
  s->lmv_tn = EC->lmv_trail_n;
}

static void elab_restore(const elab_snap *s) {
  while (EC->mv_trail_n > s->mv_tn) EC->mv_val[EC->mv_trail[--EC->mv_trail_n]] = NONE;
  while (EC->lmv_trail_n > s->lmv_tn) EC->lmv_val[EC->lmv_trail[--EC->lmv_trail_n]] = NONE;
  EC->mv_n = s->mv_n;
  EC->lmv_n = s->lmv_n;
  EC->lc_n = s->lc_n;
}

/* Instantiate a constant with fresh level metavariables */
static u32 srch_const_fresh(u32 nm) {
  u32 nl = LST(c_lps(nm))[0];
  u32 base = K.sp2;
  for (u32 i = 0; i < nl; i++) spush2(elab_fresh_lmv());
  u32 ls = list_hc(nl, K.stk2 + base);
  K.sp2 = base;
  return mk_const(nm, ls);
}

static int match_eq_type(u32 t, u32 *v_out, u32 *alpha_out, u32 *a_out, u32 *b_out);

/* If goal is an Eq whose lhs/rhs can whnf-reduce to expose subterms (e.g. Nat.add 0 (succ m) ~> succ (Nat.add 0 m)),
 * return Eq.{v} alpha (whnf lhs) (whnf rhs); otherwise return g unchanged. */
static u32 rw_expose_goal(u32 g) {
  u32 gv, galpha, glhs, grhs;
  if (match_eq_type(g, &gv, &galpha, &glhs, &grhs)) {
    u32 wl = whnf(glhs), wr = whnf(grhs);
    if (wl != glhs || wr != grhs)
      return mk_app(mk_app(mk_app(mk_const_l(K.B[B_Eq], gv), galpha), wl), wr);
  }
  return g;
}

/* Build Eq.rec rewrite wrapper:
 * Given h : Eq.{v} α a b, goal g, and direction fwd:
 *   fwd == 1 (rewrite a -> b in g): subgoal = g[a := b], wrapper(sub) = @Eq.rec.{u,v} α a (fun x _ => g[a:=x] -> g) (fun p => p) b h sub
 *   fwd == 0 (rewrite b -> a in g): subgoal = g[b := a], wrapper(sub) = @Eq.rec.{u,v} α a (fun x _ => g[b:=x]) sub b h
 * Returns subgoal type (or NONE if pat does not occur in g). */
static u32 build_rewrite_plan(u32 g, u32 eq_v, u32 alpha, u32 a, u32 b, u32 h_pf, int fwd,
                              u32 *motive_out, u32 *u_out, u32 *g_eff_out) {
  if (SC->nm_Eq_rec == NONE || ckind(SC->nm_Eq_rec) == K_NONE) return NONE;
  u32 pat = fwd ? a : b;
  u32 repl = fwd ? b : a;
  if (alpha_eq(pat, repl)) return NONE;
  u32 x_fv = mk_fvar(0, 0, alpha, NONE);
  int found = 0;
  u32 g_eff = g;
  u32 g_x = subst_subterm_go(g_eff, pat, x_fv, 0, &found);
  if (!found) {
    u32 g2 = rw_expose_goal(g);
    if (g2 != g) {
      g_eff = g2;
      g_x = subst_subterm_go(g_eff, pat, x_fv, 0, &found);
    }
  }
  if (!found) return NONE;
  u32 sub_g = inst1(abstr(g_x, 1, &x_fv), repl);
  u32 g_lvl = type_level(g_eff);
  if (g_lvl == NONE) return NONE;
  /* Build motive using original g as codomain (avoids leaking internal _f def unfoldings!) */
  u32 eq_ax = mk_app(mk_app(mk_app(mk_const_l(K.B[B_Eq], eq_v), alpha), a), x_fv);
  u32 p_fv = mk_fvar(0, 0, eq_ax, NONE);
  u32 mbody = fwd ? mk_bind(PI, 0, 0, g_x, lift(g, 1)) : g_x;
  u32 fvs[2] = {x_fv, p_fv};
  u32 motive = mk_binds(LAM, 2, fvs, mbody);
  u32 u_mot = fwd ? lsimp(limax(g_lvl, g_lvl)) : g_lvl;
  *motive_out = motive;
  *u_out = u_mot;
  if (g_eff_out) *g_eff_out = inst1(abstr(g_x, 1, &x_fv), a);
  (void)h_pf;
  return sub_g;
}

static u32 finish_rewrite_pf(u32 g, u32 eq_v, u32 u_mot, u32 alpha, u32 a, u32 b, u32 motive, u32 h_pf,
                             u32 sub_pf, int fwd) {
  u32 uls_arr[2] = {u_mot, eq_v};
  u32 rec = mk_const(SC->nm_Eq_rec, list_hc(2, uls_arr));
  if (fwd) {
    u32 id_g = mk_bind(LAM, 0, 0, g, mk_bvar(0));
    u32 fn = mk_app(mk_app(mk_app(mk_app(mk_app(mk_app(rec, alpha), a), motive), id_g), b), h_pf);
    return mk_app(fn, sub_pf);
  } else {
    return mk_app(mk_app(mk_app(mk_app(mk_app(mk_app(rec, alpha), a), motive), sub_pf), b), h_pf);
  }
}

/* Find first subterm of `e` that unifies with `pat` (used when a rewrite lemma has quantified vars). */
static int find_unify_subterm(u32 e, u32 pat) {
  elab_snap sn;
  elab_save(&sn);
  if (elab_unify(e, pat)) return 1;
  elab_restore(&sn);
  const u32 *X = E(e);
  u32 k = X[0] & 15u;
  if (k == APP) return find_unify_subterm(X[1], pat) || find_unify_subterm(X[2], pat);
  if (k == PROJ) return find_unify_subterm(X[3], pat);
  if (k == MDATA) return find_unify_subterm(X[1], pat);
  return 0;
}

/* Kernel-check candidate proof term `pf` against `goal` and `ax_mask`. */
static int srch_verify_proof(u32 pf, u32 goal, const u32 *ax_mask) {
  int ok = 0;
  /* Save jb so kernel reject doesn't abort search! */
  void *saved_jb[5];
  for (int i = 0; i < 5; i++) saved_jb[i] = K.jb[i];
  const char *saved_rej = K.rej;
  u32 saved_at = K.rej_at;
  u32 saved_sp = K.sp, saved_sp2 = K.sp2;
  if (!__builtin_setjmp(K.jb)) {
    K.safety = SAFE;
    new_gen();
    closed(pf);
    u32 pt = infer(pf, 1);
    if (def_eq(pt, goal) && srch_expr_ax_allowed(ax_mask, pf)) ok = 1;
  }
  for (int i = 0; i < 5; i++) K.jb[i] = saved_jb[i];
  K.rej = saved_rej;
  K.rej_at = saved_at;
  K.sp = saved_sp;
  K.sp2 = saved_sp2;
  return ok;
}

/* Check if e == Eq.{v} alpha a b; writes outputs and returns 1 if so. */
static int match_eq_type(u32 t, u32 *v_out, u32 *alpha_out, u32 *a_out, u32 *b_out) {
  u32 w = whnf_core(t, 1);
  if (ek(w) != APP || K.B[B_Eq] == NONE) {
    w = whnf(t);
    if (ek(w) != APP) return 0;
  }
  u32 base = K.sp;
  u32 hd = push_args(w), n = K.sp - base;
  if (ek(hd) == CONST && E(hd)[1] == K.B[B_Eq] && n == 3 && LST(E(hd)[2])[0] == 1) {
    *v_out = LST(E(hd)[2])[1];
    *alpha_out = K.stk[base];
    *a_out = K.stk[base + 1];
    *b_out = K.stk[base + 2];
    K.sp = base;
    return 1;
  }
  K.sp = base;
  return 0;
}

/* ------------------------------------------------------------------ search_step DFS */

static u32 srch_dfs(u32 goal, const srch_ctx *ctx, u32 depth);

/* Try applying candidate `cand` (with type `ct`) to solve `goal` at remaining `depth`. */
static u32 srch_try_apply_one(u32 cand, u32 goal, const srch_ctx *ctx, u32 depth) {
  u32 ct = infer(cand, 0);
  /* Unwind up to 8 Pi binders */
  u32 mvs[8], mty[8], nmv = 0;
  u32 cur_t = ct;
  elab_snap sn;
  elab_save(&sn);

  for (u32 k = 0; k < 8; k++) {
    u32 wt = whnf_core(cur_t, 1);
    if (ek(wt) != PI) {
      wt = whnf(cur_t);
      if (ek(wt) != PI) break;
    }
    u32 dom = E(wt)[2];
    u32 mv = elab_fresh_mv(dom);
    mvs[nmv] = mv;
    mty[nmv] = dom;
    nmv++;
    cur_t = inst1(E(wt)[3], mv);

    /* Try unifying cur_t with goal at this arity! */
    elab_snap sn2;
    elab_save(&sn2);
    if (elab_unify(cur_t, goal) && elab_solve_lcons()) {
      /* Solve each unsolved mvar as a subgoal */
      u32 args[8];
      int all_ok = 1;
      for (u32 j = 0; j < nmv; j++) {
        u32 z = elab_zonk_expr(mvs[j], 1, 0);
        if (elab_mv_id(z) >= 0) {
          if (depth == 0) {
            all_ok = 0;
            break;
          }
          int u_ty = 0;
          u32 sub_ty = elab_zonk_expr(mty[j], 1, &u_ty);
          if (u_ty) {
            all_ok = 0;
            break;
          }
          u32 sub_pf = srch_dfs(sub_ty, ctx, depth - 1);
          if (sub_pf == NONE) {
            all_ok = 0;
            break;
          }
          /* Assign mvar so later dependent subgoals see the witness! */
          int mid = elab_mv_id(mvs[j]);
          if (mid >= 0) elab_set_mv(mid, sub_pf);
          args[j] = sub_pf;
        } else {
          int u_arg = 0;
          args[j] = elab_zonk_expr(mvs[j], 1, &u_arg);
          if (u_arg) {
            all_ok = 0;
            break;
          }
        }
      }
      if (all_ok) {
        u32 zcand = elab_zonk_expr(cand, 1, 0);
        u32 res = mk_apps(zcand, nmv, args);
        elab_restore(&sn);
        return res;
      }
    }
    elab_restore(&sn2);
  }
  elab_restore(&sn);
  return NONE;
}

static u32 srch_try_tac(int tac, u32 goal, const srch_ctx *ctx, u32 depth) {
  switch (tac) {
  case TAC_RFL: {
    u32 v, alpha, a, b;
    if (match_eq_type(goal, &v, &alpha, &a, &b) && def_eq(a, b)) {
      return mk_app(mk_app(mk_const_l(K.B[B_Eq_refl], v), alpha), a);
    }
    return NONE;
  }

  case TAC_EXACT: {
    /* 1. Local hypotheses */
    for (u32 i = ctx->nh; i-- > 0;) {
      u32 h = ctx->hyps[i];
      if (def_eq(E(h)[2], goal)) return h;
    }
    /* 2. Allowed lemmas / axioms */
    for (u32 i = 0; i < SC->nlem; i++) {
      u32 nm = SC->lemmas[i];
      elab_snap sn;
      elab_save(&sn);
      u32 c = srch_const_fresh(nm);
      if (elab_unify(infer(c, 0), goal) && elab_solve_lcons()) {
        int uns = 0;
        u32 zc = elab_zonk_expr(c, 1, &uns);
        elab_restore(&sn);
        if (!uns) return zc;
      } else {
        elab_restore(&sn);
      }
    }
    return NONE;
  }

  case TAC_INTRO: {
    if (depth == 0 || ctx->nh >= SRCH_MAX_HYPS) return NONE;
    u32 w = whnf_core(goal, 1);
    if (ek(w) != PI) w = whnf(goal);
    if (ek(w) != PI) return NONE;
    u32 fv = mk_fvar(0, 0, E(w)[2], NONE);
    srch_ctx nctx = *ctx;
    nctx.hyps[nctx.nh] = fv;
    nctx.cased[nctx.nh] = 0;
    nctx.nh++;
    u32 sub = srch_dfs(inst1(E(w)[3], fv), &nctx, depth - 1);
    if (sub == NONE) return NONE;
    return mk_binds(LAM, 1, &fv, sub);
  }

  case TAC_CONSTRUCTOR: {
    u32 w = whnf_core(goal, 1);
    u32 base = K.sp;
    u32 hd = push_args(w), n = K.sp - base;
    if (ek(hd) != CONST || ckind(E(hd)[1]) != K_IND) {
      K.sp = base;
      w = whnf(goal);
      hd = push_args(w);
      n = K.sp - base;
      if (ek(hd) != CONST || ckind(E(hd)[1]) != K_IND) {
        K.sp = base;
        return NONE;
      }
    }
    u32 ind = E(hd)[1];
    u32 ls = E(hd)[2];
    const u32 *ir = crec(ind);
    u32 nparams = ir[3];
    const u32 *cs = LST(ir[6]);
    u32 nctors = cs[0];
    if (nparams > n || nctors == 0) {
      K.sp = base;
      return NONE;
    }
    u32 params[8];
    if (nparams > 8) {
      K.sp = base;
      return NONE;
    }
    for (u32 i = 0; i < nparams; i++) params[i] = K.stk[base + i];
    K.sp = base;

    for (u32 ci = 0; ci < nctors; ci++) {
      u32 cnm = cs[1 + ci];
      u32 cbase = mk_apps(mk_const(cnm, ls), nparams, params);
      const u32 *cr = crec(cnm);
      u32 nfields = cr[6];
      if (nfields == 0) {
        if (def_eq(infer(cbase, 0), w)) return cbase;
      } else if (depth > 0) {
        u32 pf = srch_try_apply_one(cbase, w, ctx, depth - 1);
        if (pf != NONE) return pf;
      }
    }
    return NONE;
  }

  case TAC_APPLY: {
    if (depth == 0) return NONE;
    /* Try local hypotheses first */
    for (u32 i = ctx->nh; i-- > 0;) {
      u32 pf = srch_try_apply_one(ctx->hyps[i], goal, ctx, depth - 1);
      if (pf != NONE) return pf;
    }
    /* Try allowed lemmas / axioms */
    for (u32 i = 0; i < SC->nlem; i++) {
      u32 c = srch_const_fresh(SC->lemmas[i]);
      u32 pf = srch_try_apply_one(c, goal, ctx, depth - 1);
      if (pf != NONE) return pf;
    }
    return NONE;
  }

  case TAC_CASES: {
    u32 g_lvl = type_level(goal);
    if (g_lvl == NONE) return NONE;
    for (u32 i = ctx->nh; i-- > 0;) {
      if (ctx->cased[i]) continue;
      u32 h = ctx->hyps[i];
      u32 ht = whnf(E(h)[2]);
      /* 1. False elimination (0 subgoals!) */
      if (SC->nm_False != NONE && SC->nm_False_rec != NONE && is_const0(ht, SC->nm_False)) {
        u32 motive = mk_bind(LAM, 0, 0, ht, lift(goal, 1));
        return mk_app(mk_app(mk_const_l(SC->nm_False_rec, g_lvl), motive), h);
      }
      if (depth == 0) continue;
      /* 2. Eq elimination */
      u32 eq_v, alpha, a, b;
      if (match_eq_type(ht, &eq_v, &alpha, &a, &b) && SC->nm_Eq_rec != NONE) {
        /* Try both directions: replace b with a (rev), or a with b (fwd) */
        for (int fwd = 0; fwd <= 1; fwd++) {
          u32 motive, u_mot, g_eff;
          u32 sub_g = build_rewrite_plan(goal, eq_v, alpha, a, b, h, fwd, &motive, &u_mot, &g_eff);
          if (sub_g != NONE) {
            srch_ctx nctx = *ctx;
            nctx.cased[i] = 1;
            u32 sub_pf = srch_dfs(sub_g, &nctx, depth - 1);
            if (sub_pf != NONE)
              return finish_rewrite_pf(g_eff, eq_v, u_mot, alpha, a, b, motive, h, sub_pf, fwd);
          }
        }
      }
      /* 3. Nat elimination (base + step via Nat.rec) */
      if (K.B[B_Nat] != NONE && SC->nm_Nat_rec != NONE && is_const0(ht, K.B[B_Nat])) {
        u32 n_fv = mk_fvar(0, 0, ht, NONE);
        int found = 0;
        u32 g_n = subst_subterm_go(goal, h, n_fv, 0, &found);
        if (found) {
          u32 motive = mk_binds(LAM, 1, &n_fv, g_n);
          u32 g_zero = inst1(E(motive)[3], mk_const0(K.B[B_Nat_zero]));
          u32 n2 = mk_fvar(0, 0, ht, NONE);
          u32 ih = mk_fvar(0, 0, inst1(E(motive)[3], n2), NONE);
          u32 g_succ_body = inst1(E(motive)[3], mk_app(mk_const0(K.B[B_Nat_succ]), n2));
          u32 fvs2[2] = {n2, ih};
          u32 g_succ = mk_binds(PI, 2, fvs2, g_succ_body);
          srch_ctx nctx = *ctx;
          nctx.cased[i] = 1;
          u32 pf0 = srch_dfs(g_zero, &nctx, depth - 1);
          if (pf0 != NONE) {
            u32 pf1 = srch_dfs(g_succ, &nctx, depth - 1);
            if (pf1 != NONE) {
              return mk_app(mk_app(mk_app(mk_app(mk_const_l(SC->nm_Nat_rec, g_lvl), motive), pf0), pf1), h);
            }
          }
        }
      }
      /* 4. Or elimination (when goal : Prop) */
      if (SC->nm_Or != NONE && SC->nm_Or_rec != NONE && lis_zero(g_lvl) &&
          ek(ht) == APP && ek(E(ht)[1]) == APP && is_const0(E(E(ht)[1])[1], SC->nm_Or)) {
        u32 A = E(E(ht)[1])[2], B = E(ht)[2];
        srch_ctx nctx = *ctx;
        nctx.cased[i] = 1;
        u32 gl = mk_bind(PI, 0, 0, A, lift(goal, 1));
        u32 gr = mk_bind(PI, 0, 0, B, lift(goal, 1));
        u32 pfl = srch_dfs(gl, &nctx, depth - 1);
        if (pfl != NONE) {
          u32 pfr = srch_dfs(gr, &nctx, depth - 1);
          if (pfr != NONE) {
            u32 motive = mk_bind(LAM, 0, 0, ht, lift(goal, 1));
            return mk_app(mk_app(mk_app(mk_app(mk_app(mk_app(mk_const0(SC->nm_Or_rec), A), B), motive), pfl), pfr), h);
          }
        }
      }
      /* 5. And elimination */
      if (SC->nm_And != NONE && SC->nm_And_rec != NONE &&
          ek(ht) == APP && ek(E(ht)[1]) == APP && is_const0(E(E(ht)[1])[1], SC->nm_And)) {
        u32 A = E(E(ht)[1])[2], B = E(ht)[2];
        srch_ctx nctx = *ctx;
        nctx.cased[i] = 1;
        u32 g2 = mk_bind(PI, 0, 0, A, mk_bind(PI, 0, 0, lift(B, 1), lift(goal, 2)));
        u32 pf2 = srch_dfs(g2, &nctx, depth - 1);
        if (pf2 != NONE) {
          u32 motive = mk_bind(LAM, 0, 0, ht, lift(goal, 1));
          return mk_app(mk_app(mk_app(mk_app(mk_app(mk_const_l(SC->nm_And_rec, g_lvl), A), B), motive), pf2), h);
        }
      }
    }
    return NONE;
  }

  case TAC_REWRITE: {
    if (depth == 0 || SC->nm_Eq_rec == NONE) return NONE;
    /* Try rewriting with each named lemma and local equality hyp */
    u32 total = ctx->nh + SC->nlem;
    for (u32 idx = 0; idx < total; idx++) {
      elab_snap sn;
      elab_save(&sn);
      u32 cand = (idx < ctx->nh) ? ctx->hyps[idx] : srch_const_fresh(SC->lemmas[idx - ctx->nh]);
      u32 ct = infer(cand, 0);
      u32 mvs[6], nmv = 0;
      while (nmv < 6) {
        u32 wt = whnf_core(ct, 1);
        if (ek(wt) != PI) break;
        u32 mv = elab_fresh_mv(E(wt)[2]);
        mvs[nmv++] = mv;
        ct = inst1(E(wt)[3], mv);
      }
      u32 eq_v, alpha, a, b;
      if (match_eq_type(ct, &eq_v, &alpha, &a, &b)) {
        for (int fwd = 1; fwd >= 0; fwd--) {
          elab_snap sn2;
          elab_save(&sn2);
          u32 pat = fwd ? a : b;
          u32 g_search = goal;
          int matched_sub = find_unify_subterm(g_search, pat);
          if (!matched_sub) {
            u32 g2 = rw_expose_goal(goal);
            if (g2 != goal) {
              g_search = g2;
              matched_sub = find_unify_subterm(g_search, pat);
            }
          }
          if (matched_sub && elab_solve_lcons()) {
            int u1 = 0;
            u32 za = elab_zonk_expr(a, 1, &u1);
            u32 zb = elab_zonk_expr(b, 1, &u1);
            u32 zalpha = elab_zonk_expr(alpha, 1, &u1);
            u32 h_pf = elab_zonk_expr(mk_apps(cand, nmv, mvs), 1, &u1);
            u32 zv = lsimp(elab_zonk_lvl(eq_v, 1));
            if (!u1) {
              u32 motive, u_mot, g_a;
              u32 sub_g = build_rewrite_plan(goal, zv, zalpha, za, zb, h_pf, fwd, &motive, &u_mot, &g_a);
              if (sub_g != NONE) {
                u32 sub_pf = srch_dfs(sub_g, ctx, depth - 1);
                if (sub_pf != NONE) {
                  u32 res = finish_rewrite_pf(g_a, zv, u_mot, zalpha, za, zb, motive, h_pf, sub_pf, fwd);
                  elab_restore(&sn);
                  return res;
                }
              }
            }
          }
          elab_restore(&sn2);
        }
      }
      elab_restore(&sn);
    }
    return NONE;
  }
  default:
    return NONE;
  }
}

static u32 srch_dfs(u32 goal, const srch_ctx *ctx, u32 depth) {
  if (SC->steps >= SC->fuel) return NONE;
  SC->steps++;
  for (u32 i = 0; i < NTAC; i++) {
    if (SC->steps >= SC->fuel) return NONE;
    u32 pf = srch_try_tac(SC->order[i], goal, ctx, depth);
    if (pf != NONE) return pf;
  }
  return NONE;
}

/* Complete untrusted agenda order into a fair permutation of all NTAC tactics. */
static void srch_parse_agenda(const u8 *p, u32 len, u8 out[NTAC]) {
  static const u8 def_ord[NTAC] = {TAC_RFL, TAC_EXACT, TAC_INTRO, TAC_CONSTRUCTOR, TAC_APPLY, TAC_CASES, TAC_REWRITE};
  u8 seen[NTAC] = {0};
  u32 n = 0;
  u32 i = 0;
  while (i < len) {
    while (i < len && (p[i] == ' ' || p[i] == '\t' || p[i] == ',' || p[i] == ';')) i++;
    u32 s = i;
    while (i < len && p[i] != ',' && p[i] != ';' && p[i] != ' ' && p[i] != '\t' && p[i] != '\r' && p[i] != '\n') i++;
    if (i > s) {
      int t = -1;
      if (str_eq_c(p + s, i - s, "rfl")) t = TAC_RFL;
      else if (str_eq_c(p + s, i - s, "exact")) t = TAC_EXACT;
      else if (str_eq_c(p + s, i - s, "intro")) t = TAC_INTRO;
      else if (str_eq_c(p + s, i - s, "constructor")) t = TAC_CONSTRUCTOR;
      else if (str_eq_c(p + s, i - s, "apply")) t = TAC_APPLY;
      else if (str_eq_c(p + s, i - s, "cases")) t = TAC_CASES;
      else if (str_eq_c(p + s, i - s, "rewrite")) t = TAC_REWRITE;
      if (t >= 0 && !seen[t]) {
        seen[t] = 1;
        out[n++] = (u8)t;
      }
    }
  }
  for (u32 k = 0; k < NTAC; k++)
    if (!seen[def_ord[k]]) out[n++] = def_ord[k];
}

/* Core reusable search_step(agenda, goal, fuel) with iterative deepening and kernel verification.
 * Returns 1 and writes kernel-checked proof into *pf_out, else 0 (search_exhausted). */
static int search_solve(u32 goal, u64 fuel, const u8 order[NTAC], const u32 *lemmas, u32 nlem,
                        const u32 *ax_mask, u32 *pf_out, u64 *steps_out) {
  u32 nw = (u32)((sizeof(srch_cfg) + 3u) / 4u);
  SC = (srch_cfg *)abal(nw);
  lk_zero((u32 *)SC, nw);
  srch_lookup_recs(SC);
  SC->ax_mask = ax_mask;
  SC->fuel = fuel ? fuel : 500u;
  SC->steps = 0;
  for (u32 i = 0; i < NTAC; i++) SC->order[i] = order[i];
  for (u32 i = 0; i < nlem && SC->nlem < SRCH_MAX_LEMMAS; i++) {
    u32 nm = lemmas[i];
    if (nm != NONE && ckind(nm) != K_NONE && srch_ax_allowed(ax_mask, ENV(nm)[3]))
      SC->lemmas[SC->nlem++] = nm;
  }

  srch_ctx ctx;
  ctx.nh = 0;
  /* Bound kernel reduction steps during search and catch fuel/resource longjmps cleanly. */
  void *saved_jb[5];
  for (int i = 0; i < 5; i++) saved_jb[i] = K.jb[i];
  u64 saved_kfuel = K.fuel, saved_ksteps = K.steps;
  u32 saved_sp = K.sp, saved_sp2 = K.sp2;
  u64 kfuel_lim = saved_kfuel ? saved_kfuel : (SC->fuel * 500u + 20000u);
  int found = 0;
  u32 found_pf = NONE;
  for (u32 max_d = 0; max_d <= 10 && SC->steps < SC->fuel && !found; max_d++) {
    K.fuel = kfuel_lim;
    K.steps = 0;
    K.sp = saved_sp;
    K.sp2 = saved_sp2;
    EC->unify_fuel = SC->fuel * 200u + 10000u;
    EC->unify_steps = 0;
    if (!__builtin_setjmp(K.jb)) {
      u32 pf = srch_dfs(goal, &ctx, max_d);
      if (pf != NONE && srch_verify_proof(pf, goal, ax_mask)) {
        found = 1;
        found_pf = pf;
      }
    } else {
      /* Fuel/resource hit on a branch; stop safely (never crash) */
      break;
    }
  }
  for (int i = 0; i < 5; i++) K.jb[i] = saved_jb[i];
  K.fuel = saved_kfuel;
  K.steps = saved_ksteps;
  K.sp = saved_sp;
  K.sp2 = saved_sp2;
  if (steps_out) *steps_out = SC->steps;
  if (found) {
    if (pf_out) *pf_out = found_pf;
    return 1;
  }
  return 0;
}

/* Resolve goal string: "@e<idx>", existing decl name (takes its type), or surface expression via elab_step. */
static u32 parse_goal_spec(const u8 *p, u32 len) {
  trim_span(&p, &len);
  if (!len) reject("no_goal", NONE);
  if (len >= 3 && p[0] == '@' && p[1] == 'e' && p[2] >= '0' && p[2] <= '9') {
    u32 idx = 0;
    for (u32 i = 2; i < len; i++) {
      if (p[i] < '0' || p[i] > '9') reject("bad_goal_idx", NONE);
      idx = idx * 10u + (u32)(p[i] - '0');
    }
    if (idx >= K.nE) reject("bad_goal_idx", NONE);
    return idx;
  }
  /* Check if it's a single dotted declaration name in K.env */
  int simple_name = 1;
  for (u32 i = 0; i < len; i++)
    if (!is_ident_cont(p[i]) && p[i] != '.') simple_name = 0;
  if (simple_name) {
    u32 n = 0, q = 0;
    while (q < len) {
      u32 r = q;
      while (r < len && p[r] != '.') r++;
      n = name_find(n, (const char *)(p + q), r - q);
      if (n == NONE) break;
      q = r < len ? r + 1 : r;
    }
    if (n != NONE && ckind(n) != K_NONE && LST(c_lps(n))[0] == 0) {
      /* If it is a Prop/Type constant itself (like False, True), return mk_const0(n);
       * if it is a theorem/axiom whose type is a Prop (like two_two), return c_type(n)! */
      u32 ct = c_type(n);
      if (ek(whnf(ct)) == SORT) return mk_const0(n);
      return ct;
    }
  }
  u32 sort_ty = NONE;
  u32 g = elab_string_with_ctx(p, len, NONE, 100000u, &sort_ty);
  ensure_sort(sort_ty, g);
  return g;
}

static u32 parse_name_list(const u8 *p, u32 len, u32 *out, u32 cap) {
  u32 n = 0, i = 0;
  while (i < len) {
    while (i < len && (p[i] == ' ' || p[i] == '\t' || p[i] == ',' || p[i] == ';')) i++;
    u32 s = i;
    while (i < len && p[i] != ',' && p[i] != ';' && p[i] != ' ' && p[i] != '\t' && p[i] != '\r' && p[i] != '\n') i++;
    if (i > s && n < cap) {
      u32 nm = 0, q = s;
      while (q < i) {
        u32 r = q;
        while (r < i && p[r] != '.') r++;
        nm = name_find(nm, (const char *)(p + q), r - q);
        if (nm == NONE) break;
        q = r < i ? r + 1 : r;
      }
      if (nm != NONE && ckind(nm) != K_NONE) out[n++] = nm;
    }
  }
  return n;
}

/* ------------------------------------------------------------------ LKM_SEARCH driver */

static int run_search_mode(const lk_config *c) {
  if (!c->aux || c->aux_len == 0) {
    out_s("search reject(no_input)\n");
    return 1;
  }
  new_gen();
  K.aen = K.aln = K.ann = K.abn = 0;
  K.sp = K.sp2 = 0;
  K.steps = 0;
  if (__builtin_setjmp(K.jb)) {
    out_s("search reject(");
    out_s(K.rej ? K.rej : "search");
    out_s(")\n");
    return 1;
  }
  elab_init_ctx();

  const u8 *goal_p = 0, *ag_p = 0, *lem_p = 0;
  u32 goal_l = 0, ag_l = 0, lem_l = 0;
  u64 sfuel = c->fuel ? c->fuel : 500u;

  u32 pos = 0;
  int has_hdr = 0;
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
      has_hdr = 1;
    } else if (line_starts(lp, ll, "goal:", &rv, &rl)) {
      goal_p = rv;
      goal_l = rl;
      has_hdr = 1;
    } else if (line_starts(lp, ll, "agenda:", &rv, &rl)) {
      ag_p = rv;
      ag_l = rl;
      has_hdr = 1;
    } else if (line_starts(lp, ll, "lemmas:", &rv, &rl)) {
      lem_p = rv;
      lem_l = rl;
      has_hdr = 1;
    } else if (line_starts(lp, ll, "fuel:", &rv, &rl)) {
      u64 v = 0;
      for (u32 i = 0; i < rl && rv[i] >= '0' && rv[i] <= '9'; i++) v = v * 10u + (u64)(rv[i] - '0');
      if (v) sfuel = v;
      has_hdr = 1;
    }
  }
  if (!has_hdr) {
    goal_p = c->aux;
    goal_l = c->aux_len;
  }
  if (!goal_p || !goal_l) reject("search_no_goal", NONE);

  u32 goal = parse_goal_spec(goal_p, goal_l);
  u8 order[NTAC];
  srch_parse_agenda(ag_p, ag_l, order);
  u32 lemmas[SRCH_MAX_LEMMAS], nlem = 0;
  if (lem_p && lem_l) nlem = parse_name_list(lem_p, lem_l, lemmas, SRCH_MAX_LEMMAS);

  u32 pf = NONE;
  u64 steps = 0;
  if (search_solve(goal, sfuel, order, lemmas, nlem, 0, &pf, &steps)) {
    u32 *axb = abal(K.axw ? K.axw : 1u);
    ax_collect_expr(pf, axb);
    u32 *axb2 = abal(K.axw ? K.axw : 1u);
    ax_collect_expr(goal, axb2);
    for (u32 i = 0; i < K.axw; i++) axb[i] |= axb2[i];

    out_s("search_found ");
    canon_print_stdout(pf);
    out_s("\ngoal_type ");
    canon_print_stdout(goal);
    out_s("\nverdict derived");
    put_axbits(axb);
    out_s("\nsteps=");
    out_u((u32)steps);
    lk_putc('\n');
    return 0;
  } else {
    out_s("search_exhausted fuel=");
    out_u((u32)sfuel);
    out_s(" steps=");
    out_u((u32)steps);
    lk_putc('\n');
    return 1;
  }
}

/* ------------------------------------------------------------------ LKM_TACTIC driver (§4 tactic_step) */

typedef struct {
  u32 mv; /* goal metavariable */
  u32 ty; /* goal type (may mention local fvars in ctx) */
  const u8 *hptr[SRCH_MAX_HYPS];
  u32 hlen[SRCH_MAX_HYPS];
  u32 hfv[SRCH_MAX_HYPS];
  u32 nh;
} tac_goal;

static u32 tac_elab_in_goal(const tac_goal *g, const u8 *src, u32 len, u32 exp_ty) {
  EC->src = src;
  EC->len = len;
  EC->pos = 0;
  EC->has_cur = 0;
  EC->loc_n = 0;
  for (u32 i = 0; i < g->nh && EC->loc_n < ELAB_MAX_LOC; i++) {
    EC->loc_ptr[EC->loc_n] = g->hptr[i];
    EC->loc_len[EC->loc_n] = g->hlen[i];
    EC->loc_fv[EC->loc_n] = g->hfv[i];
    EC->loc_n++;
  }
  u32 r = elab_parse_expr(exp_ty);
  if (etok_peek().kind != ETK_EOF) reject("tactic_trailing", NONE);
  return r;
}

static u32 tac_find_hyp(const tac_goal *g, const u8 *p, u32 l) {
  for (u32 i = g->nh; i-- > 0;)
    if (str_eq_bb(g->hptr[i], g->hlen[i], p, l)) return g->hfv[i];
  return NONE;
}

static int run_tactic_mode(const lk_config *c) {
  if (!c->aux || c->aux_len == 0) {
    out_s("tactic reject(no_input)\n");
    return 1;
  }
  new_gen();
  K.aen = K.aln = K.ann = K.abn = 0;
  K.sp = K.sp2 = 0;
  K.steps = 0;
  if (__builtin_setjmp(K.jb)) {
    out_s("tactic reject(");
    out_s(K.rej ? K.rej : "tactic");
    out_s(")\n");
    return 1;
  }
  elab_init_ctx();
  u32 nw_sc = (u32)((sizeof(srch_cfg) + 3u) / 4u);
  SC = (srch_cfg *)abal(nw_sc);
  lk_zero((u32 *)SC, nw_sc);
  srch_lookup_recs(SC);

  const u8 *goal_p = 0;
  u32 goal_l = 0;
  u64 tfuel = c->fuel ? c->fuel : 500u;
  const u8 *script_p = 0;
  u32 script_l = 0;

  u32 pos = 0;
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
    } else if (line_starts(lp, ll, "goal:", &rv, &rl)) {
      goal_p = rv;
      goal_l = rl;
    } else if (line_starts(lp, ll, "fuel:", &rv, &rl)) {
      u64 v = 0;
      for (u32 i = 0; i < rl && rv[i] >= '0' && rv[i] <= '9'; i++) v = v * 10u + (u64)(rv[i] - '0');
      if (v) tfuel = v;
    } else if (line_starts(lp, ll, "script:", &rv, &rl)) {
      script_p = c->aux + pos;
      script_l = c->aux_len - pos;
      break;
    }
  }
  if (!goal_p || !goal_l) reject("tactic_no_goal", NONE);
  u32 goal = parse_goal_spec(goal_p, goal_l);

  /* Allocate goal queue in K.ab */
  tac_goal *gs = (tac_goal *)abal((u32)((sizeof(tac_goal) * SRCH_MAX_GOALS + 3u) / 4u));
  u32 ng = 1;
  u32 root_mv = elab_fresh_mv(goal);
  gs[0].mv = root_mv;
  gs[0].ty = goal;
  gs[0].nh = 0;

  /* Defer lambda abstraction of `intro` fvars until all subgoals are solved (innermost-first). */
  u32 *intro_mid = abal(ELAB_MAX_MV);
  u32 *intro_fv = abal(ELAB_MAX_MV);
  u32 nintro = 0;

  u32 step_no = 0;
  u32 sp = 0;
  while (sp < script_l) {
    u32 s = sp;
    while (sp < script_l && script_p[sp] != '\n') sp++;
    u32 e = sp;
    if (sp < script_l) sp++;
    const u8 *lp = script_p + s;
    u32 ll = e - s;
    trim_span(&lp, &ll);
    if (!ll || (ll >= 2 && lp[0] == '-' && lp[1] == '-')) continue;
    if (step_no >= tfuel) reject("tactic_fuel", NONE);
    if (ng == 0) reject("tactic_no_goals", NONE);

    /* Pop front goal (gs[0]) */
    tac_goal cur = gs[0];
    for (u32 i = 1; i < ng; i++) gs[i - 1] = gs[i];
    ng--;
    int cur_mid = elab_mv_id(cur.mv);
    cur.ty = elab_zonk_expr(cur.ty, 0, 0);

    const u8 *arg;
    u32 alen;
    u32 added = 0;
    tac_goal new_gs[4];

    if (str_eq_c(lp, ll, "rfl")) {
      u32 v, alpha, a, b;
      if (!match_eq_type(cur.ty, &v, &alpha, &a, &b) || !def_eq(a, b)) reject("tactic_rfl_failed", NONE);
      EC->mv_val[cur_mid] = mk_app(mk_app(mk_const_l(K.B[B_Eq_refl], v), alpha), a);
    } else if (str_eq_c(lp, ll, "intro") || line_starts(lp, ll, "intro ", &arg, &alen)) {
      if (str_eq_c(lp, ll, "intro")) {
        arg = (const u8 *)"_h";
        alen = 2;
      }
      u32 w = whnf_core(cur.ty, 1);
      if (ek(w) != PI) w = whnf(cur.ty);
      if (ek(w) != PI) reject("tactic_intro_not_pi", NONE);
      if (cur.nh >= SRCH_MAX_HYPS) reject("tactic_hyp_cap", NONE);
      u32 fv = mk_fvar(0, 0, E(w)[2], NONE);
      u32 sub_ty = inst1(E(w)[3], fv);
      u32 sub_mv = elab_fresh_mv(sub_ty);
      if (nintro >= ELAB_MAX_MV) reject("tactic_intro_cap", NONE);
      intro_mid[nintro] = (u32)cur_mid;
      intro_fv[nintro] = fv;
      nintro++;
      EC->mv_val[cur_mid] = sub_mv;
      new_gs[0] = cur;
      new_gs[0].mv = sub_mv;
      new_gs[0].ty = sub_ty;
      new_gs[0].hptr[new_gs[0].nh] = arg;
      new_gs[0].hlen[new_gs[0].nh] = alen;
      new_gs[0].hfv[new_gs[0].nh] = fv;
      new_gs[0].nh++;
      added = 1;
    } else if (line_starts(lp, ll, "exact ", &arg, &alen)) {
      u32 tm = tac_elab_in_goal(&cur, arg, alen, cur.ty);
      EC->mv_val[cur_mid] = tm;
    } else if (str_eq_c(lp, ll, "constructor") || line_starts(lp, ll, "constructor ", &arg, &alen)) {
      u32 cidx = 0;
      if (!str_eq_c(lp, ll, "constructor") && alen > 0) {
        for (u32 i = 0; i < alen && arg[i] >= '0' && arg[i] <= '9'; i++) cidx = cidx * 10u + (u32)(arg[i] - '0');
      }
      u32 w = whnf_core(cur.ty, 1);
      u32 base = K.sp;
      u32 hd = push_args(w), n = K.sp - base;
      if (ek(hd) != CONST || ckind(E(hd)[1]) != K_IND) {
        K.sp = base;
        w = whnf(cur.ty);
        hd = push_args(w);
        n = K.sp - base;
      }
      if (ek(hd) != CONST || ckind(E(hd)[1]) != K_IND) reject("tactic_ctor_not_ind", NONE);
      u32 ind = E(hd)[1], ls = E(hd)[2];
      const u32 *ir = crec(ind);
      u32 np = ir[3];
      const u32 *cs = LST(ir[6]);
      if (cidx >= cs[0] || np > n) reject("tactic_bad_ctor", NONE);
      u32 ctm = mk_apps(mk_const(cs[1 + cidx], ls), np, K.stk + base);
      K.sp = base;
      u32 ct = infer(ctm, 0);
      u32 mvs[8], mty[8], nmv = 0;
      while (nmv < 8) {
        u32 wt = whnf_core(ct, 1);
        if (ek(wt) != PI) break;
        mty[nmv] = E(wt)[2];
        mvs[nmv] = elab_fresh_mv(mty[nmv]);
        ct = inst1(E(wt)[3], mvs[nmv]);
        nmv++;
      }
      if (!elab_unify(ct, cur.ty)) reject("tactic_ctor_mismatch", NONE);
      EC->mv_val[cur_mid] = mk_apps(ctm, nmv, mvs);
      for (u32 j = 0; j < nmv; j++) {
        if (elab_mv_id(elab_follow(mvs[j])) >= 0) {
          if (added >= 4) reject("tactic_subgoal_cap", NONE);
          new_gs[added] = cur;
          new_gs[added].mv = mvs[j];
          new_gs[added].ty = elab_zonk_expr(mty[j], 0, 0);
          added++;
        }
      }
    } else if (line_starts(lp, ll, "apply ", &arg, &alen)) {
      u32 cand = tac_elab_in_goal(&cur, arg, alen, NONE);
      u32 ct = infer(cand, 0);
      u32 mvs[8], mty[8], nmv = 0;
      int matched = 0;
      for (;;) {
        elab_snap sn;
        elab_save(&sn);
        if (elab_unify(ct, cur.ty)) {
          matched = 1;
          break;
        }
        elab_restore(&sn);
        u32 wt = whnf_core(ct, 1);
        if (ek(wt) != PI) wt = whnf(ct);
        if (ek(wt) != PI || nmv >= 8) break;
        mty[nmv] = E(wt)[2];
        mvs[nmv] = elab_fresh_mv(mty[nmv]);
        ct = inst1(E(wt)[3], mvs[nmv]);
        nmv++;
      }
      if (!matched) reject("tactic_apply_failed", NONE);
      EC->mv_val[cur_mid] = mk_apps(cand, nmv, mvs);
      for (u32 j = 0; j < nmv; j++) {
        if (elab_mv_id(elab_follow(mvs[j])) >= 0) {
          if (added >= 4) reject("tactic_subgoal_cap", NONE);
          new_gs[added] = cur;
          new_gs[added].mv = mvs[j];
          new_gs[added].ty = elab_zonk_expr(mty[j], 0, 0);
          added++;
        }
      }
    } else if (line_starts(lp, ll, "cases ", &arg, &alen)) {
      u32 h = tac_find_hyp(&cur, arg, alen);
      if (h == NONE) reject("tactic_cases_unknown_hyp", NONE);
      u32 ht = whnf(E(h)[2]);
      u32 g_lvl = type_level(cur.ty);
      if (g_lvl == NONE) reject("tactic_cases_sort", NONE);
      u32 eq_v, alpha, a, b;
      if (SC->nm_False != NONE && SC->nm_False_rec != NONE && is_const0(ht, SC->nm_False)) {
        u32 motive = mk_bind(LAM, 0, 0, ht, lift(cur.ty, 1));
        EC->mv_val[cur_mid] = mk_app(mk_app(mk_const_l(SC->nm_False_rec, g_lvl), motive), h);
      } else if (K.B[B_Nat] != NONE && SC->nm_Nat_rec != NONE && is_const0(ht, K.B[B_Nat])) {
        u32 n_fv = mk_fvar(0, 0, ht, NONE);
        int found = 0;
        u32 g_n = subst_subterm_go(cur.ty, h, n_fv, 0, &found);
        u32 motive = found ? mk_binds(LAM, 1, &n_fv, g_n) : mk_bind(LAM, 0, 0, ht, lift(cur.ty, 1));
        u32 g_zero = inst1(E(motive)[3], mk_const0(K.B[B_Nat_zero]));
        u32 n2 = mk_fvar(0, 0, ht, NONE);
        u32 ih = mk_fvar(0, 0, inst1(E(motive)[3], n2), NONE);
        u32 fvs2[2] = {n2, ih};
        u32 g_succ = mk_binds(PI, 2, fvs2, inst1(E(motive)[3], mk_app(mk_const0(K.B[B_Nat_succ]), n2)));
        u32 mv0 = elab_fresh_mv(g_zero), mv1 = elab_fresh_mv(g_succ);
        EC->mv_val[cur_mid] = mk_app(mk_app(mk_app(mk_app(mk_const_l(SC->nm_Nat_rec, g_lvl), motive), mv0), mv1), h);
        new_gs[0] = cur; new_gs[0].mv = mv0; new_gs[0].ty = g_zero;
        new_gs[1] = cur; new_gs[1].mv = mv1; new_gs[1].ty = g_succ;
        added = 2;
      } else if (match_eq_type(ht, &eq_v, &alpha, &a, &b) && SC->nm_Eq_rec != NONE) {
        u32 motive, u_mot, g_eff;
        int fwd = 0;
        u32 sub_g = build_rewrite_plan(cur.ty, eq_v, alpha, a, b, h, 0, &motive, &u_mot, &g_eff);
        if (sub_g == NONE) {
          fwd = 1;
          sub_g = build_rewrite_plan(cur.ty, eq_v, alpha, a, b, h, 1, &motive, &u_mot, &g_eff);
        }
        if (sub_g == NONE) reject("tactic_cases_eq_no_occ", NONE);
        u32 mv0 = elab_fresh_mv(sub_g);
        EC->mv_val[cur_mid] = finish_rewrite_pf(g_eff, eq_v, u_mot, alpha, a, b, motive, h, mv0, fwd);
        new_gs[0] = cur; new_gs[0].mv = mv0; new_gs[0].ty = sub_g;
        added = 1;
      } else if (SC->nm_Or != NONE && SC->nm_Or_rec != NONE && lis_zero(g_lvl) &&
                 ek(ht) == APP && ek(E(ht)[1]) == APP && is_const0(E(E(ht)[1])[1], SC->nm_Or)) {
        u32 A = E(E(ht)[1])[2], B = E(ht)[2];
        u32 gl = mk_bind(PI, 0, 0, A, lift(cur.ty, 1));
        u32 gr = mk_bind(PI, 0, 0, B, lift(cur.ty, 1));
        u32 mv0 = elab_fresh_mv(gl), mv1 = elab_fresh_mv(gr);
        u32 motive = mk_bind(LAM, 0, 0, ht, lift(cur.ty, 1));
        EC->mv_val[cur_mid] = mk_app(mk_app(mk_app(mk_app(mk_app(mk_app(mk_const0(SC->nm_Or_rec), A), B), motive), mv0), mv1), h);
        new_gs[0] = cur; new_gs[0].mv = mv0; new_gs[0].ty = gl;
        new_gs[1] = cur; new_gs[1].mv = mv1; new_gs[1].ty = gr;
        added = 2;
      } else if (SC->nm_And != NONE && SC->nm_And_rec != NONE &&
                 ek(ht) == APP && ek(E(ht)[1]) == APP && is_const0(E(E(ht)[1])[1], SC->nm_And)) {
        u32 A = E(E(ht)[1])[2], B = E(ht)[2];
        u32 g2 = mk_bind(PI, 0, 0, A, mk_bind(PI, 0, 0, lift(B, 1), lift(cur.ty, 2)));
        u32 mv0 = elab_fresh_mv(g2);
        u32 motive = mk_bind(LAM, 0, 0, ht, lift(cur.ty, 1));
        EC->mv_val[cur_mid] = mk_app(mk_app(mk_app(mk_app(mk_app(mk_const_l(SC->nm_And_rec, g_lvl), A), B), motive), mv0), h);
        new_gs[0] = cur; new_gs[0].mv = mv0; new_gs[0].ty = g2;
        added = 1;
      } else {
        reject("tactic_cases_unsupported", NONE);
      }
    } else if (line_starts(lp, ll, "rewrite ", &arg, &alen)) {
      int fwd = 1;
      if (alen >= 2 && arg[0] == '<' && arg[1] == '-') {
        fwd = 0;
        arg += 2;
        alen -= 2;
        trim_span(&arg, &alen);
      }
      u32 cand = tac_elab_in_goal(&cur, arg, alen, NONE);
      u32 ct = infer(cand, 0);
      u32 mvs[6], nmv = 0;
      while (nmv < 6) {
        u32 wt = whnf_core(ct, 1);
        if (ek(wt) != PI) break;
        mvs[nmv] = elab_fresh_mv(E(wt)[2]);
        ct = inst1(E(wt)[3], mvs[nmv]);
        nmv++;
      }
      u32 eq_v, alpha, a, b;
      if (!match_eq_type(ct, &eq_v, &alpha, &a, &b)) reject("tactic_rw_not_eq", NONE);
      u32 pat = fwd ? a : b;
      u32 g_search = cur.ty;
      if (!find_unify_subterm(g_search, pat)) {
        u32 g2 = rw_expose_goal(cur.ty);
        if (g2 == cur.ty || !find_unify_subterm(g2, pat)) reject("tactic_rw_no_match", NONE);
        g_search = g2;
      }
      u32 za = elab_zonk_expr(a, 0, 0), zb = elab_zonk_expr(b, 0, 0), zalpha = elab_zonk_expr(alpha, 0, 0);
      u32 h_pf = elab_zonk_expr(mk_apps(cand, nmv, mvs), 0, 0);
      u32 zv = lsimp(elab_zonk_lvl(eq_v, 0));
      u32 motive, u_mot, g_a;
      u32 sub_g = build_rewrite_plan(cur.ty, zv, zalpha, za, zb, h_pf, fwd, &motive, &u_mot, &g_a);
      if (sub_g == NONE) reject("tactic_rw_failed", NONE);
      u32 mv0 = elab_fresh_mv(sub_g);
      EC->mv_val[cur_mid] = finish_rewrite_pf(g_a, zv, u_mot, zalpha, za, zb, motive, h_pf, mv0, fwd);
      new_gs[0] = cur; new_gs[0].mv = mv0; new_gs[0].ty = sub_g;
      added = 1;
    } else {
      reject("tactic_unknown", NONE);
    }

    if (ng + added > SRCH_MAX_GOALS) reject("tactic_goal_cap", NONE);
    /* Prepend new subgoals in front */
    for (u32 i = ng; i-- > 0;) gs[i + added] = gs[i];
    for (u32 i = 0; i < added; i++) gs[i] = new_gs[i];
    ng += added;
    step_no++;
    out_s("step ");
    out_u(step_no);
    out_s(": goals=");
    out_u(ng);
    lk_putc('\n');
  }

  if (ng != 0) reject("tactic_unsolved_goals", NONE);
  if (!elab_solve_lcons()) reject("tactic_univ_unify", NONE);
  /* Abstract deferred intro fvars from innermost to outermost so all subgoal solutions are captured */
  for (u32 i = nintro; i-- > 0;) {
    u32 mid = intro_mid[i];
    u32 fv = intro_fv[i];
    u32 body = elab_zonk_expr(EC->mv_val[mid], 1, 0);
    EC->mv_val[mid] = mk_binds(LAM, 1, &fv, body);
  }
  int uns = 0;
  u32 pf = elab_zonk_expr(root_mv, 1, &uns);
  if (uns) reject("tactic_unsolved_mvar", NONE);

  /* Full kernel check of resulting term! */
  K.safety = SAFE;
  new_gen();
  closed(pf);
  u32 pt = infer(pf, 1);
  if (!def_eq(pt, goal)) reject("tactic_type_mismatch", NONE);

  u32 *axb = abal(K.axw ? K.axw : 1u);
  ax_collect_expr(pf, axb);
  u32 *axb2 = abal(K.axw ? K.axw : 1u);
  ax_collect_expr(goal, axb2);
  for (u32 i = 0; i < K.axw; i++) axb[i] |= axb2[i];

  out_s("tactic_term ");
  canon_print_stdout(pf);
  out_s("\ngoal_type ");
  canon_print_stdout(goal);
  out_s("\nverdict derived");
  put_axbits(axb);
  lk_putc('\n');
  return 0;
}
