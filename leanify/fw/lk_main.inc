/* lk_main.inc: the declaration driver and verdicts.
 *
 * Each declaration record is checked the way Lean's kernel adds the corresponding declaration
 * (add_axiom, add_definition, add_theorem, add_opaque, add_quot, add_inductive, add_mutual),
 * against the environment built from the records before it that were accepted. A rejection undoes
 * every environment change the record made, so later records see exactly the accepted prefix.
 *
 * Verdict lines:   <record> <name> derived[A,...] | admitted[A,...] | reject(<rule>,e<expr>|-)
 * The bracket lists the axioms the declaration rests on (transitively); a declaration that admits
 * itself (an axiom, or unsafe/partial code, which is accepted without a derivation) is `admitted`
 * and lists itself. */

static void new_gen(void) {
  if (++K.gen == 0) {
    lk_zero(K.cache, NCACHE * (K.cmask + 1u) * 4u);
    K.gen = 1;
  }
}

static void decl_begin(u32 d) {
  new_gen();
  K.aen = K.aln = K.ann = K.abn = 0;
  K.sp = K.sp2 = 0;
  K.fvser = 0;
  K.eager = 0;
  K.steps = 0;
  K.nundo = 0;
  K.cur_decl = d;
  K.rej = 0;
  K.rej_at = NONE;
  K.cur_lps = K.nil;
  K.safety = SAFE;
}

/* ------------------------------------------------------------------ the declaration kinds */

static void check_header(const u32 *R) {
  need_fresh(R[1]);
  lps_nodup(R[2]);
  K.cur_lps = R[2];
  closed(R[3]);
  ensure_sort(infer(R[3], 1), R[3]);
}
static void check_value(u32 val, u32 ty, const char *rule) {
  closed(val);
  if (!def_eq(infer(val, 1), ty)) reject(rule, val);
}

static void check_axiom(u32 d) {
  const u32 *R = drec(d);
  K.safety = R[4] ? UNSAFE : SAFE;
  check_header(R);
  env_set(R[1], K_AXIOM | (R[4] ? F_UNSAFE : 0), K.fd[d], d + 1);
}

static void check_def(u32 d) {
  const u32 *R = drec(d);
  K.safety = SAFE;
  check_header(R);
  check_value(R[4], R[3], "def_type_mismatch");
  env_set(R[1], K_DEF, K.fd[d], d + 1);
}

static void check_thm(u32 d) {
  const u32 *R = drec(d);
  K.safety = SAFE;
  check_header(R);
  if (!is_prop(R[3])) reject("thm_not_prop", R[3]);
  check_value(R[4], R[3], "thm_type_mismatch");
  env_set(R[1], K_THM, K.fd[d], d + 1);
}

static void check_opaque(u32 d) {
  const u32 *R = drec(d);
  K.safety = R[5] ? UNSAFE : SAFE;
  check_header(R);
  check_value(R[4], R[3], "opaque_type_mismatch");
  env_set(R[1], K_OPAQUE | (R[5] ? F_UNSAFE : 0), K.fd[d], d + 1);
}

/* the record index of the last member of the unsafe/partial definition block of record d */
static u32 block_last(u32 d) {
  const u32 *A = LST(drec(d)[8]);
  u32 last = d;
  for (u32 i = 0; i < A[0]; i++) {
    u32 p = ENV(A[1 + i])[2];
    if (p && p - 1 > last && drec(p - 1)[0] == D_DEF) last = p - 1;
  }
  return last;
}

/* the members' records of the block of record d (Lean's add_mutual): headers, then all names, then values */
static u32 *blk;
static u32 nblk;
static void check_block(u32 d) {
  const u32 *R = drec(d);
  const u32 *A = LST(R[8]);
  u32 n = A[0];
  if (!n || n > MAXC) reject("mutual_block", NONE);
  blk = abal(n);
  nblk = 0;
  int self = 0;
  for (u32 i = 0; i < n; i++) {
    u32 m = A[1 + i], p = ENV(m)[2];
    if (!p) reject("mutual_missing", NONE);
    const u32 *M = drec(p - 1);
    if (M[0] != D_DEF || M[1] != m || M[7] != R[7] || !lists_eq(M[8], R[8])) reject("mutual_block", NONE);
    for (u32 j = 0; j < i; j++)
      if (blk[j] == p - 1) reject("mutual_block", NONE);
    blk[nblk++] = p - 1;
    self |= p - 1 == d;
  }
  if (!self) reject("mutual_block", NONE);
  K.safety = R[7] == UNSAFE ? UNSAFE : PARTIAL;
  u32 fl = R[7] == UNSAFE ? F_UNSAFE : F_PARTIAL;
  for (u32 i = 0; i < n; i++) {
    new_gen(); /* the infer caches are per universe-parameter context */
    check_header(drec(blk[i]));
  }
  for (u32 i = 0; i < n; i++) {
    need_fresh(drec(blk[i])[1]);
    env_set(drec(blk[i])[1], K_DEF | fl, K.fd[blk[i]], blk[i] + 1);
  }
  for (u32 i = 0; i < n; i++) {
    const u32 *M = drec(blk[i]);
    new_gen();
    K.cur_lps = M[2];
    check_value(M[4], M[3], "def_type_mismatch");
  }
}

/* add record d to the environment without checking it (the assumed prefix) */
static void assume_decl(u32 d) {
  const u32 *R = drec(d);
  u32 dref = K.fd[d];
  switch (R[0]) {
  case D_AXIOM: env_set(R[1], K_AXIOM | (R[4] ? F_UNSAFE : 0), dref, d + 1); break;
  case D_DEF: env_set(R[1], K_DEF | (R[7] == UNSAFE ? F_UNSAFE : R[7] == PARTIAL ? F_PARTIAL : 0), dref, d + 1); break;
  case D_THM: env_set(R[1], K_THM, dref, d + 1); break;
  case D_OPAQUE: env_set(R[1], K_OPAQUE | (R[5] ? F_UNSAFE : 0), dref, d + 1); break;
  case D_QUOT: env_set(R[1], K_QUOT, dref, d + 1); break;
  default: {
    u32 nt = R[1], nc = R[2], nr = R[3];
    u32 uf = (nt && ((R[12] >> 1) & 1u)) ? F_UNSAFE : 0, cb = dref + 16 + 36 * nt, rb = cb + 32 * nc;
    for (u32 i = 0; i < nt; i++) env_set(R[4 + 9 * i], K_IND | uf, dref + 16 + 36 * i, d + 1);
    for (u32 i = 0; i < nc; i++) env_set(R[4 + 9 * nt + 8 * i], K_CTOR | uf, cb + 32 * i, d + 1);
    for (u32 i = 0; i < nr; i++) {
      const u32 *Q = LST(rb + 40 * i);
      env_set(Q[0], K_REC | uf, rb + 40 * i, d + 1);
      ENV(Q[0])[4] = major_induct(Q[2], Q[4] + Q[6] + Q[7] + Q[5]);
    }
  }
  }
}

static int assuming;
static void check_decl(u32 d) {
  const u32 *R = drec(d);
  if (assuming) {
    assume_decl(d);
    return;
  }
  switch (R[0]) {
  case D_AXIOM: check_axiom(d); break;
  case D_DEF:
    if (R[7] == SAFE)
      check_def(d);
    else
      check_block(d);
    break;
  case D_THM: check_thm(d); break;
  case D_OPAQUE: check_opaque(d); break;
  case D_QUOT: check_quot(d, K.fd[d]); break;
  default: check_ind(d, K.fd[d]);
  }
}

__attribute__((noinline)) static int run_decl(u32 d) {
  decl_begin(d);
  if (__builtin_setjmp(K.jb)) {
    env_undo();
    return 0;
  }
  check_decl(d);
  return 1;
}

/* ------------------------------------------------------------------ axioms */

static void ax_walk(u32 d, u32 e) {
  u32 *dst = K.axs + d * K.axw, base = K.sp;
  K.stk[K.sp++] = e;
  while (K.sp > base) {
    u32 x = K.stk[--K.sp];
    if (K.stamp[x] == K.stampv) continue;
    K.stamp[x] = K.stampv;
    const u32 *X = E(x);
    switch (X[0] & 15u) {
    case CONST: {
      u32 r = ENV(X[1])[3];
      if (r && r - 1 != d) {
        const u32 *src = K.axs + (r - 1) * K.axw;
        for (u32 i = 0; i < K.axw; i++) dst[i] |= src[i];
      }
      break;
    }
    case APP:
      K.stk[K.sp++] = X[1];
      K.stk[K.sp++] = X[2];
      break;
    case LAM:
    case PI:
      K.stk[K.sp++] = X[2];
      K.stk[K.sp++] = X[3];
      break;
    case LET:
      K.stk[K.sp++] = X[2];
      K.stk[K.sp++] = X[3];
      K.stk[K.sp++] = X[4];
      break;
    case MDATA: K.stk[K.sp++] = X[1]; break;
    case PROJ: K.stk[K.sp++] = X[3]; break;
    default: break;
    }
  }
}

/* the axioms of record d: its own (if it admits itself) and those of every constant it mentions */
static void ax_collect(u32 d, u32 into) {
  const u32 *R = drec(d);
  if (K.axo[d] != NONE) K.axs[into * K.axw + K.axo[d] / 32u] |= 1u << (K.axo[d] % 32u);
  switch (R[0]) {
  case D_AXIOM:
  case D_QUOT: ax_walk(into, R[3]); break;
  case D_DEF:
  case D_THM:
  case D_OPAQUE:
    ax_walk(into, R[3]);
    ax_walk(into, R[4]);
    break;
  default: {
    u32 nt = R[1], nc = R[2], nr = R[3];
    const u32 *T = R + 4, *C = T + 9 * nt, *Q = C + 8 * nc;
    for (u32 i = 0; i < nt; i++) ax_walk(into, T[9 * i + 2]);
    for (u32 i = 0; i < nc; i++) ax_walk(into, C[8 * i + 2]);
    for (u32 i = 0; i < nr; i++) {
      ax_walk(into, Q[10 * i + 2]);
      const u32 *L = LST(Q[10 * i + 8]);
      for (u32 r = 0; r < L[0]; r += 3) ax_walk(into, L[3 + r]);
    }
  }
  }
}

/* ------------------------------------------------------------------ verdicts */

static u32 dname(u32 d) {
  const u32 *R = drec(d);
  return R[0] == D_IND ? (R[1] ? R[4] : 0) : R[1];
}
static void put_axset(u32 d) {
  lk_putc('[');
  int first = 1;
  for (u32 o = 0; o < K.nax; o++)
    if ((K.axs[d * K.axw + o / 32u] >> (o % 32u)) & 1u) {
      if (!first) lk_putc(',');
      first = 0;
      put_name(K.axlist[o]);
    }
  lk_putc(']');
}
/* pins of an accepted record, with the arena to itself (a pin that does not fit is just not set) */
__attribute__((noinline)) static int run_pins(u32 d) {
  if (!K.pins_on) return 0;
  K.aen = K.aln = K.ann = K.abn = 0;
  K.sp = K.sp2 = 0;
  if (__builtin_setjmp(K.jb)) return 0;
  pin_check(d);
  if (K.flags & LKF_PRINT_PINS) pin_record(d);
  return 1;
}

static void verdict(u32 d, int ok, const char *rule, u32 at) {
  int pinned = ok ? run_pins(d) : 0;
  if (K.flags & LKF_QUIET) return;
  out_u(d);
  lk_putc(' ');
  put_name(dname(d));
  lk_putc(' ');
  if (ok) {
    out_s(K.axo[d] != NONE ? "admitted" : "derived");
    put_axset(d);
    if ((K.flags & LKF_PRINT_PINS) && pinned && K.prs[d] == 2) {
      out_s(" pin=");
      for (u32 i = 0; i < 8; i++) out_hex(K.prd[8 * d + i], 8);
    }
  } else {
    out_s("reject(");
    out_s(rule);
    lk_putc(',');
    if (at < K.nE) {
      lk_putc('e');
      out_u(at);
    } else
      lk_putc('-');
    lk_putc(')');
  }
  lk_putc('\n');
}

/* ------------------------------------------------------------------ entry */

int lk_run(const lk_config *c) {
  lk_zero((u32 *)&K, (u32)(sizeof K / 4));
  K.flags = c->flags;
  if (c->mode != LKM_CHECK) K.flags |= LKF_QUIET;
  K.fuel = c->fuel;
  if (load(c) < 0) {
    out_s("lkb: malformed or does not fit\n");
    return -1;
  }
  u32 first = c->first < K.nD ? c->first : K.nD;
  u32 end = c->count && c->count < K.nD - first ? first + c->count : K.nD;
  u32 nder = 0, nadm = 0, nrej = 0, nass = 0;
  for (u32 d = 0; d < end; d++) {
    if (K.dstat[d]) continue;
    const u32 *R = drec(d);
    assuming = d < first;
    if (!assuming && R[0] == D_DEF && R[7] != SAFE && block_last(d) > d) {
      K.dstat[d] = 3; /* deferred to the block's last member */
      continue;
    }
    nblk = 0;
    int ok = run_decl(d);
    if (assuming) {
      if (!ok) {
        out_s("lkb: assumed record ");
        out_u(d);
        out_s(" does not fit the environment\n");
        return -1;
      }
      K.dstat[d] = 1;
      stamp_next();
      ax_collect(d, d);
      run_pins(d);
      nass++;
      continue;
    }
    if (ok && nblk) {
      /* the block's members, by the `all` list check_block verified */
      const u32 *A = LST(R[8]);
      stamp_next();
      for (u32 i = 0; i < A[0]; i++) ax_collect(ENV(A[1 + i])[2] - 1, d);
      for (u32 i = 0; i < A[0]; i++) {
        u32 q = ENV(A[1 + i])[2] - 1;
        if (q != d)
          for (u32 w = 0; w < K.axw; w++) K.axs[q * K.axw + w] = K.axs[d * K.axw + w];
      }
      for (u32 q = 0; q <= d; q++) {
        int mem = 0;
        for (u32 i = 0; i < A[0]; i++) mem |= ENV(A[1 + i])[2] == q + 1;
        if (!mem) continue;
        K.dstat[q] = 1;
        verdict(q, 1, 0, 0);
        if (K.axo[q] != NONE)
          nadm++;
        else
          nder++;
      }
      continue;
    }
    if (ok) {
      K.dstat[d] = 1;
      stamp_next();
      ax_collect(d, d);
      verdict(d, 1, 0, 0);
      if (K.axo[d] != NONE)
        nadm++;
      else
        nder++;
    } else {
      const char *rule = K.rej;
      u32 at = K.rej_at;
      if (R[0] == D_DEF && R[7] != SAFE) {
        /* every deferred member of this record's block shares the verdict */
        const u32 *A = LST(R[8]);
        for (u32 q = 0; q < d; q++) {
          if (K.dstat[q] != 3) continue;
          int mem = 0;
          for (u32 i = 0; i < A[0]; i++) mem |= ENV(A[1 + i])[2] == q + 1;
          if (!mem) continue;
          K.dstat[q] = 2;
          verdict(q, 0, rule, at);
          nrej++;
        }
      }
      K.dstat[d] = 2;
      verdict(d, 0, rule, at);
      nrej++;
    }
  }
  for (u32 d = first; d < end; d++)
    if (K.dstat[d] == 3) {
      K.dstat[d] = 2;
      verdict(d, 0, "mutual_incomplete", NONE);
      nrej++;
    }
  if (c->mode == LKM_CANONICAL) return run_canonical_mode(c, first, end, nrej);
  if (c->mode == LKM_ELAB) return run_elab_mode(c);
  if (c->mode == LKM_SEARCH) return run_search_mode(c);
  if (c->mode == LKM_TACTIC) return run_tactic_mode(c);
  if (c->mode == LKM_SELECT) return run_select_mode(c);
  if (c->mode == LKM_ENV_CHECK) return run_env_check_mode(c, first, end, nrej);
  out_s("decls=");
  out_u(nder + nadm + nrej);
  out_s(" derived=");
  out_u(nder);
  out_s(" admitted=");
  out_u(nadm);
  out_s(" rejected=");
  out_u(nrej);
  if (nass) {
    out_s(" assumed=");
    out_u(nass);
  }
  lk_putc('\n');
  return (int)nrej;
}
