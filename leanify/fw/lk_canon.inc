/* lk_canon.inc: §2 pinned canonical printer over kernel normal form (β/ζ-normal, mdata stripped,
 * no δ) and byte-equality sentence checker.
 *
 * Output is explicit, alpha-invariant Lean 4 syntax that pinned Lean v4.36.0 elaborates back to
 * the same kernel term. Matches leanify/canonical.py byte-for-byte on every expression. */

enum { CS_STDOUT = 0, CS_SHA = 1, CS_CHECK = 2 };

typedef struct {
  int mode;
  sha_t *sha;
  const u8 *want;
  u32 want_len;
  u32 pos;
  u32 mismatch_at; /* NONE if no mismatch so far */
} canon_sink;

static canon_sink CS;

static void c_putc(u8 c) {
  if (CS.mode == CS_STDOUT) {
    lk_putc((int)c);
  } else {
    if (CS.sha) sha_byte(CS.sha, c);
    if (CS.mode == CS_CHECK) {
      if (CS.mismatch_at == NONE) {
        if (CS.pos >= CS.want_len || CS.want[CS.pos] != c) CS.mismatch_at = CS.pos;
      }
      CS.pos++;
    }
  }
}

static void c_puts(const char *s) {
  while (*s) c_putc((u8)*s++);
}

static void c_putu(u32 v) {
  char b[12];
  int i = 0;
  do {
    b[i++] = (char)('0' + v % 10u);
    v /= 10u;
  } while (v);
  while (i) c_putc((u8)b[--i]);
}

static void c_put_name(u32 n) {
  u32 comps[96], k = 0;
  while (n && k < 96) {
    comps[k++] = n;
    n = Nm(n)[1];
  }
  if (!k) c_puts("[anonymous]");
  for (u32 i = k; i-- > 0;) {
    const u32 *N = Nm(comps[i]);
    if (N[0] == 1) {
      const u32 *S = LST(N[2]);
      const u8 *b = (const u8 *)(S + 1);
      for (u32 j = 0; j < S[0]; j++) c_putc(b[j]);
    } else if (N[0] == 2) {
      c_putu(N[2]);
    } else {
      c_puts("_aux");
      c_putu(N[2]);
    }
    if (i) c_putc('.');
  }
}

static void c_put_level(u32 l, int parens) {
  u32 k = 0;
  while (Lv(l)[0] == L_SUCC) {
    k++;
    l = Lv(l)[1];
  }
  const u32 *L = Lv(l);
  if (L[0] == L_ZERO) {
    c_putu(k);
    return;
  }
  if (k > 0) {
    if (parens) c_putc('(');
    c_put_level(l, 1);
    c_puts(" + ");
    c_putu(k);
    if (parens) c_putc(')');
    return;
  }
  if (L[0] == L_PARAM) {
    c_put_name(L[1]);
    return;
  }
  if (parens) c_putc('(');
  c_puts(L[0] == L_MAX ? "max " : "imax ");
  c_put_level(L[1], 1);
  c_putc(' ');
  c_put_level(L[2], 1);
  if (parens) c_putc(')');
}

static void c_put_nat(const u32 *N) {
  if (N[0] == 0) {
    c_putc('0');
    return;
  }
  if (N[0] == 1) {
    c_putu(N[1]);
    return;
  }
  /* Multi-limb decimal via repeated division by 10^9 using nat_divmod (zero libgcc u64 div). */
  u32 saved_abn = K.abn;
  u32 base2 = K.sp2;
  u32 *ten9 = nat_small(1000000000u);
  const u32 *cur = N;
  while (cur[0] > 0) {
    u32 *q, *r;
    nat_divmod(cur, ten9, &q, &r);
    spush2(r[0] ? r[1] : 0u);
    cur = q;
  }
  u32 cnt = K.sp2 - base2;
  c_putu(K.stk2[base2 + cnt - 1]);
  for (u32 i = cnt - 1; i-- > 0;) {
    u32 v = K.stk2[base2 + i];
    char d[9];
    for (int j = 8; j >= 0; j--) {
      d[j] = (char)('0' + v % 10u);
      v /= 10u;
    }
    for (int j = 0; j < 9; j++) c_putc((u8)d[j]);
  }
  K.sp2 = base2;
  K.abn = saved_abn;
}

static void c_put_str(const u32 *S) {
  static const char hex[] = "0123456789abcdef";
  const u8 *b = (const u8 *)(S + 1);
  u32 n = S[0];
  c_putc('"');
  for (u32 i = 0; i < n; i++) {
    u8 ch = b[i];
    if (ch == '\\')
      c_puts("\\\\");
    else if (ch == '"')
      c_puts("\\\"");
    else if (ch == '\n')
      c_puts("\\n");
    else if (ch == '\r')
      c_puts("\\r");
    else if (ch == '\t')
      c_puts("\\t");
    else if (ch >= 0x20 && ch <= 0x7E)
      c_putc(ch);
    else if (ch < 0x80) {
      c_puts("\\x");
      c_putc((u8)hex[ch >> 4]);
      c_putc((u8)hex[ch & 15u]);
    } else {
      c_putc(ch);
    }
  }
  c_putc('"');
}

/* Kernel canonical normal form: β/ζ-normal, mdata stripped, binder metadata cleared, no δ. */
static u32 canon_nf_go(u32 e, u32 ep) {
  u32 r;
  if (mget(ep, e, 0x5CA1u, &r)) return r;
  tick();
  const u32 *X = E(e);
  u32 k = X[0] & 15u;
  switch (k) {
  case MDATA:
    r = canon_nf_go(X[1], ep);
    break;
  case LET: {
    u32 inst = inst1(X[4], X[3]);
    r = canon_nf_go(inst, ep);
    break;
  }
  case APP: {
    u32 f = canon_nf_go(X[1], ep);
    if (ek(f) == LAM) {
      u32 inst = inst1(E(f)[3], X[2]);
      r = canon_nf_go(inst, ep);
    } else {
      u32 a = canon_nf_go(X[2], ep);
      r = (f == X[1] && a == X[2]) ? e : mk_app(f, a);
    }
    break;
  }
  case LAM:
  case PI: {
    u32 dom = canon_nf_go(X[2], ep);
    u32 body = canon_nf_go(X[3], ep);
    r = mk_bind(k, 0, 0, dom, body);
    break;
  }
  case PROJ: {
    u32 s = canon_nf_go(X[3], ep);
    r = s == X[3] ? e : mk_proj(X[1], X[2], s);
    break;
  }
  default:
    r = e;
    break;
  }
  mput(ep, e, 0x5CA1u, r);
  return r;
}

static u32 canon_nf(u32 e) { return canon_nf_go(e, new_epoch()); }

static void c_put_expr(u32 e, u32 depth) {
  const u32 *X = E(e);
  u32 k = X[0] & 15u;
  switch (k) {
  case BVAR:
    if (X[1] < depth) {
      c_puts("_x");
      c_putu(depth - 1u - X[1]);
    } else {
      c_puts("_b");
      c_putu(X[1]);
    }
    break;
  case FVAR:
    c_puts("_f");
    c_putu(X[1]);
    break;
  case SORT:
    c_puts("(Sort ");
    c_put_level(X[1], 1);
    c_putc(')');
    break;
  case CONST: {
    c_putc('@');
    c_put_name(X[1]);
    const u32 *L = LST(X[2]);
    if (L[0] > 0) {
      c_puts(".{");
      for (u32 i = 0; i < L[0]; i++) {
        if (i) c_puts(", ");
        c_put_level(L[1 + i], 0);
      }
      c_putc('}');
    }
    break;
  }
  case APP: {
    u32 base = K.sp;
    u32 head = push_args(e), n = K.sp - base;
    c_putc('(');
    c_put_expr(head, depth);
    for (u32 i = 0; i < n; i++) {
      c_putc(' ');
      c_put_expr(K.stk[base + i], depth);
    }
    c_putc(')');
    K.sp = base;
    break;
  }
  case PI:
    c_puts("(forall (_x");
    c_putu(depth);
    c_puts(" : ");
    c_put_expr(X[2], depth);
    c_puts("), ");
    c_put_expr(X[3], depth + 1u);
    c_putc(')');
    break;
  case LAM:
    c_puts("(fun (_x");
    c_putu(depth);
    c_puts(" : ");
    c_put_expr(X[2], depth);
    c_puts(") => ");
    c_put_expr(X[3], depth + 1u);
    c_putc(')');
    break;
  case LITNAT:
    c_puts("(nat_lit ");
    c_put_nat(LST(X[1]));
    c_putc(')');
    break;
  case LITSTR:
    c_put_str(LST(X[1]));
    break;
  case PROJ:
    c_puts("((");
    c_put_expr(X[3], depth);
    c_puts(").");
    c_putu(X[2] + 1u);
    c_putc(')');
    break;
  case MDATA:
    c_put_expr(X[1], depth);
    break;
  case LET:
    c_puts("(let _x");
    c_putu(depth);
    c_puts(" : ");
    c_put_expr(X[2], depth);
    c_puts(" := ");
    c_put_expr(X[3], depth);
    c_puts("; ");
    c_put_expr(X[4], depth + 1u);
    c_putc(')');
    break;
  default:
    c_puts("_bad");
    break;
  }
}

static void canon_print_stdout(u32 e) {
  u32 nf = canon_nf(e);
  CS.mode = CS_STDOUT;
  CS.sha = 0;
  c_put_expr(nf, 0);
}

static void canon_hash_expr(u32 e, sha_t *s) {
  u32 nf = canon_nf(e);
  CS.mode = CS_SHA;
  CS.sha = s;
  c_put_expr(nf, 0);
}

/* Returns 1 if canonical(e) is byte-for-byte identical to want[0..want_len), else 0.
 * Writes SHA-256 of canonical(e) into dig[0..7] and mismatch position into *at_out. */
static int canon_check_eq(u32 e, const u8 *want, u32 want_len, u32 *dig, u32 *at_out) {
  u32 nf = canon_nf(e);
  sha_t s;
  sha_init(&s);
  CS.mode = CS_CHECK;
  CS.sha = &s;
  CS.want = want;
  CS.want_len = want_len;
  CS.pos = 0;
  CS.mismatch_at = NONE;
  c_put_expr(nf, 0);
  sha_done(&s, dig);
  if (CS.mismatch_at == NONE && CS.pos != want_len) CS.mismatch_at = CS.pos;
  if (at_out) *at_out = CS.mismatch_at;
  return CS.mismatch_at == NONE;
}

static void canon_print_one(u32 d, u32 nm, u32 ty) {
  new_gen();
  K.aen = K.aln = K.ann = K.abn = 0;
  K.sp = K.sp2 = 0;
  K.steps = 0;
  out_u(d);
  lk_putc(' ');
  put_name(nm);
  lk_putc(' ');
  canon_print_stdout(ty);
  lk_putc('\n');
}

/* LKM_CANONICAL driver:
 * - Without cfg->aux: checks all decls in [first, end) and prints canonical(type) for every
 *   declared constant (for inductives: types, ctors, recs).
 * - With cfg->aux: sentence equality checker.
 *   aux format: "<decl_name>\n<expected_sentence>" (trailing \n/\r on sentence stripped only if
 *   absent? NO: exact byte equality! Only the separator '\n' after decl_name is consumed; if no
 *   '\n' appears, checks the last accepted declaration against all of aux[0..aux_len)). */
static int run_canonical_mode(const lk_config *c, u32 first, u32 end, u32 nrej) {
  if (!c->aux || c->aux_len == 0) {
    if (nrej) return (int)nrej;
    for (u32 d = first; d < end; d++) {
      if (K.dstat[d] != 1) continue;
      const u32 *R = drec(d);
      if (__builtin_setjmp(K.jb)) {
        out_u(d);
        lk_putc(' ');
        put_name(dname(d));
        out_s(" reject(");
        out_s(K.rej ? K.rej : "canon");
        out_s(",-)\n");
        return 1;
      }
      if (R[0] == D_IND) {
        u32 nt = R[1], nc = R[2], nr = R[3];
        const u32 *T = R + 4, *C = T + 9 * nt, *Q = C + 8 * nc;
        for (u32 i = 0; i < nt; i++) canon_print_one(d, T[9 * i], T[9 * i + 2]);
        for (u32 i = 0; i < nc; i++) canon_print_one(d, C[8 * i], C[8 * i + 2]);
        for (u32 i = 0; i < nr; i++) canon_print_one(d, Q[10 * i], Q[10 * i + 2]);
      } else {
        canon_print_one(d, R[1], R[3]);
      }
    }
    return 0;
  }

  /* Sentence equality mode */
  const u8 *aux = c->aux;
  u32 len = c->aux_len;
  u32 nl = NONE;
  for (u32 i = 0; i < len; i++) {
    if (aux[i] == '\n') {
      nl = i;
      break;
    }
  }
  u32 target_n = NONE;
  const u8 *want = aux;
  u32 want_len = len;
  if (nl != NONE) {
    /* Lookup target_n from aux[0..nl) */
    u32 n = 0, p = 0;
    while (p < nl) {
      u32 q = p;
      while (q < nl && aux[q] != '.') q++;
      n = name_find(n, (const char *)(aux + p), q - p);
      if (n == NONE) break;
      p = q < nl ? q + 1 : q;
    }
    target_n = n;
    want = aux + nl + 1;
    want_len = len - nl - 1;
  } else {
    /* Default to the last accepted declaration in [first, end) */
    for (u32 d = end; d-- > first;) {
      if (K.dstat[d] == 1) {
        target_n = dname(d);
        break;
      }
    }
  }

  if (target_n == NONE || ckind(target_n) == K_NONE) {
    out_s("sentence_eq - reject(unknown_const)\n");
    return 1;
  }
  u32 decl_r = ENV(target_n)[3];
  if (!decl_r || K.dstat[decl_r - 1] != 1) {
    out_s("sentence_eq ");
    put_name(target_n);
    out_s(" reject(not_accepted)\n");
    return 1;
  }
  u32 d = decl_r - 1;
  if (K.axo[d] != NONE) {
    out_s("sentence_eq ");
    put_name(target_n);
    out_s(" reject(admitted_not_derived)\n");
    return 1;
  }

  new_gen();
  K.aen = K.aln = K.ann = K.abn = 0;
  K.sp = K.sp2 = 0;
  K.steps = 0;
  if (__builtin_setjmp(K.jb)) {
    out_s("sentence_eq ");
    put_name(target_n);
    out_s(" reject(");
    out_s(K.rej ? K.rej : "canon");
    out_s(")\n");
    return 1;
  }
  u32 dig[8], at = NONE;
  int eq = canon_check_eq(c_type(target_n), want, want_len, dig, &at);
  out_s("sentence_eq ");
  put_name(target_n);
  if (eq) {
    out_s(" derived");
    put_axset(d);
    out_s(" match sha256=");
    for (u32 i = 0; i < 8; i++) out_hex(dig[i], 8);
    lk_putc('\n');
    return 0;
  } else {
    out_s(" mismatch at=");
    out_u(at);
    out_s(" want_len=");
    out_u(want_len);
    out_s(" got_len=");
    out_u(CS.pos);
    lk_putc('\n');
    return 1;
  }
}
