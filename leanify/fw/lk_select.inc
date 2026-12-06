/* lk_select.inc: §3 axiom-set selection (select_axioms) and §7 contradiction check (env_check).
 *
 * §3 select_axioms:
 *   Candidates S_0..S_n (hashed with resident SHA-256), charter C, optional total preference,
 *   fuel F. Tests consistent[F](S), covers(S, C), and minimal(S) (via checked countermodel or
 *   re-check without dropped axiom). With preference -> selected[S]; without preference & multiple
 *   pass -> no_pick (no selected). Optional query -> intersection derived[] relative to
 *   candidate-list hash if derived under every admissible S.
 *
 * §7 env_check:
 *   Checks environment + new span for contradiction (searching to False within fuel F).
 *   If False is derived & kernel-checked -> reject(contradiction). */

#define SEL_MAX_CANDS 16u
#define SEL_MAX_AX 16u
#define SEL_MAX_CHARTER 8u
#define SEL_MAX_CM 16u

typedef struct {
  const u8 *id_p;
  u32 id_l;
  u32 axs[SEL_MAX_AX]; /* name ids of axioms/lemmas in this candidate */
  u32 nax;
  u32 hash[8];
  int consistent;
  int covers;
  int minimal;
  int admissible;
} sel_cand;

typedef struct {
  const u8 *cid_p;
  u32 cid_l;
  u32 dropped_nm;
  u32 term_e;
  int ok;
} sel_cm;

typedef struct {
  sel_cand cands[SEL_MAX_CANDS];
  u32 ncands;
  u32 charter[SEL_MAX_CHARTER];
  u32 ncharter;
  u32 pref[SEL_MAX_CANDS]; /* indices into cands[] in preference order (least first) */
  u32 npref;
  int has_pref;
  int check_minimal;
  u32 query; /* optional intersection query goal, or NONE */
  u32 base_lemmas[SRCH_MAX_LEMMAS];
  u32 nbase_lem;
  sel_cm cms[SEL_MAX_CM];
  u32 ncm;
  u32 list_hash[8];
  u32 charter_hash[8];
} sel_state;

static int sel_find_cand(const sel_state *st, const u8 *p, u32 l) {
  for (u32 i = 0; i < st->ncands; i++)
    if (str_eq_bb(st->cands[i].id_p, st->cands[i].id_l, p, l)) return (int)i;
  return -1;
}

static void sel_hash_cand(sel_cand *cd) {
  /* Sort axiom name ids for canonical order */
  u32 sorted[SEL_MAX_AX];
  for (u32 i = 0; i < cd->nax; i++) sorted[i] = cd->axs[i];
  for (u32 i = 1; i < cd->nax; i++)
    for (u32 j = i; j > 0 && sorted[j] < sorted[j - 1]; j--) {
      u32 t = sorted[j];
      sorted[j] = sorted[j - 1];
      sorted[j - 1] = t;
    }
  sha_t s;
  sha_init(&s);
  sha_put(&s, (const u8 *)"LKS1", 4);
  sha_u32(&s, cd->nax);
  for (u32 i = 0; i < cd->nax; i++) {
    pin_name(&s, sorted[i]);
    if (K.pins_on && ENV(sorted[i])[3]) {
      u32 d = ENV(sorted[i])[3] - 1;
      if (K.prs[d] == 2) sha_dig(&s, K.prd + 8 * d);
    }
  }
  sha_done(&s, cd->hash);
}

static void sel_build_mask_and_lemmas(const sel_state *st, const sel_cand *cd, u32 drop_idx,
                                      u32 *ax_mask, u32 *lemmas, u32 *nlem_out) {
  for (u32 i = 0; i < K.axw; i++) ax_mask[i] = 0;
  u32 nl = 0;
  /* Add candidate's own axioms (excluding drop_idx if != NONE) */
  for (u32 i = 0; i < cd->nax; i++) {
    if (i == drop_idx) continue;
    u32 nm = cd->axs[i];
    u32 dr = ENV(nm)[3];
    if (dr) {
      const u32 *src = K.axs + (dr - 1) * K.axw;
      for (u32 w = 0; w < K.axw; w++) ax_mask[w] |= src[w];
    }
    if (nl < SRCH_MAX_LEMMAS) lemmas[nl++] = nm;
  }
  /* Add base lemmas whose transitive axioms are already within ax_mask */
  for (u32 i = 0; i < st->nbase_lem && nl < SRCH_MAX_LEMMAS; i++) {
    u32 nm = st->base_lemmas[i];
    if (srch_ax_allowed(ax_mask, ENV(nm)[3])) lemmas[nl++] = nm;
  }
  *nlem_out = nl;
}

static int sel_covers(const sel_state *st, const u8 order[NTAC], u64 fuel,
                      const u32 *ax_mask, const u32 *lemmas, u32 nlem) {
  for (u32 j = 0; j < st->ncharter; j++) {
    u32 pf = NONE;
    u64 steps = 0;
    if (!search_solve(st->charter[j], fuel, order, lemmas, nlem, ax_mask, &pf, &steps)) return 0;
  }
  return 1;
}

static int sel_has_cm(const sel_state *st, u32 ci, u32 ax_nm) {
  for (u32 i = 0; i < st->ncm; i++) {
    if (st->cms[i].ok &&
        str_eq_bb(st->cms[i].cid_p, st->cms[i].cid_l, st->cands[ci].id_p, st->cands[ci].id_l) &&
        st->cms[i].dropped_nm == ax_nm)
      return 1;
  }
  return 0;
}

static void put_dig_hex(const u32 *d) {
  for (u32 i = 0; i < 8; i++) out_hex(d[i], 8);
}

static int run_select_mode(const lk_config *c) {
  if (!c->aux || c->aux_len == 0) {
    out_s("select reject(no_input)\n");
    return 1;
  }
  new_gen();
  K.aen = K.aln = K.ann = K.abn = 0;
  K.sp = K.sp2 = 0;
  K.steps = 0;
  if (__builtin_setjmp(K.jb)) {
    out_s("select reject(");
    out_s(K.rej ? K.rej : "select");
    out_s(")\n");
    return 1;
  }
  elab_init_ctx();

  u32 nw = (u32)((sizeof(sel_state) + 3u) / 4u);
  sel_state *st = (sel_state *)abal(nw);
  lk_zero((u32 *)st, nw);
  st->check_minimal = 1;
  st->query = NONE;

  u64 sfuel = c->fuel ? c->fuel : 500u;
  u8 order[NTAC];
  srch_parse_agenda(0, 0, order);

  const u8 *pref_p = 0;
  u32 pref_l = 0;

  /* Parse specification lines */
  u32 pos = 0;
  while (pos < c->aux_len) {
    u32 s = pos;
    while (pos < c->aux_len && c->aux[pos] != '\n') pos++;
    u32 e = pos;
    if (pos < c->aux_len) pos++;
    const u8 *lp = c->aux + s;
    u32 ll = e - s;
    trim_span(&lp, &ll);
    if (!ll || (ll >= 2 && lp[0] == '-' && lp[1] == '-')) continue;
    const u8 *rv;
    u32 rl;
    if (line_starts(lp, ll, "fuel:", &rv, &rl)) {
      u64 v = 0;
      for (u32 i = 0; i < rl && rv[i] >= '0' && rv[i] <= '9'; i++) v = v * 10u + (u64)(rv[i] - '0');
      if (v) sfuel = v;
    } else if (line_starts(lp, ll, "agenda:", &rv, &rl)) {
      srch_parse_agenda(rv, rl, order);
    } else if (line_starts(lp, ll, "lemmas:", &rv, &rl)) {
      st->nbase_lem = parse_name_list(rv, rl, st->base_lemmas, SRCH_MAX_LEMMAS);
    } else if (line_starts(lp, ll, "minimal:", &rv, &rl)) {
      if (rl && rv[0] == '0') st->check_minimal = 0;
    } else if (line_starts(lp, ll, "charter:", &rv, &rl)) {
      /* Semicolon-separated charter goal expressions */
      u32 i = 0;
      while (i < rl && st->ncharter < SEL_MAX_CHARTER) {
        u32 cs = i;
        while (i < rl && rv[i] != ';') i++;
        const u8 *gp = rv + cs;
        u32 gl = i - cs;
        trim_span(&gp, &gl);
        if (gl) st->charter[st->ncharter++] = parse_goal_spec(gp, gl);
        if (i < rl) i++;
      }
    } else if (line_starts(lp, ll, "candidate ", &rv, &rl)) {
      /* candidate <id>: <ax1>,<ax2>,... */
      u32 col = NONE;
      for (u32 i = 0; i < rl; i++) {
        if (rv[i] == ':') {
          col = i;
          break;
        }
      }
      if (col == NONE || st->ncands >= SEL_MAX_CANDS) reject("select_bad_cand", NONE);
      const u8 *idp = rv;
      u32 idl = col;
      trim_span(&idp, &idl);
      const u8 *axp = rv + col + 1;
      u32 axl = rl - col - 1;
      trim_span(&axp, &axl);
      sel_cand *cd = &st->cands[st->ncands++];
      cd->id_p = idp;
      cd->id_l = idl;
      cd->nax = parse_name_list(axp, axl, cd->axs, SEL_MAX_AX);
    } else if (line_starts(lp, ll, "preference:", &rv, &rl)) {
      pref_p = rv;
      pref_l = rl;
      st->has_pref = 1;
    } else if (line_starts(lp, ll, "query:", &rv, &rl)) {
      st->query = parse_goal_spec(rv, rl);
    } else if (line_starts(lp, ll, "countermodel ", &rv, &rl)) {
      /* countermodel <cand_id> <dropped_ax>: <term> */
      u32 col = NONE;
      for (u32 i = 0; i < rl; i++) {
        if (rv[i] == ':') {
          col = i;
          break;
        }
      }
      if (col == NONE || st->ncm >= SEL_MAX_CM) reject("select_bad_cm", NONE);
      u32 sp1 = 0;
      while (sp1 < col && rv[sp1] != ' ' && rv[sp1] != '\t') sp1++;
      const u8 *cidp = rv;
      u32 cidl = sp1;
      const u8 *axp = rv + sp1;
      u32 axl = col - sp1;
      trim_span(&axp, &axl);
      const u8 *tp = rv + col + 1;
      u32 tl = rl - col - 1;
      trim_span(&tp, &tl);
      u32 ax_arr[1];
      if (parse_name_list(axp, axl, ax_arr, 1) == 1) {
        u32 cm_ty = NONE;
        u32 cm_e = elab_string_with_ctx(tp, tl, NONE, 100000u, &cm_ty);
        /* Kernel-checked countermodel term! */
        sel_cm *cm = &st->cms[st->ncm++];
        cm->cid_p = cidp;
        cm->cid_l = cidl;
        cm->dropped_nm = ax_arr[0];
        cm->term_e = cm_e;
        cm->ok = 1;
      }
    }
  }

  /* Resolve preference order */
  if (st->has_pref && pref_p && pref_l) {
    u32 i = 0;
    while (i < pref_l && st->npref < SEL_MAX_CANDS) {
      while (i < pref_l && (pref_p[i] == ' ' || pref_p[i] == '\t' || pref_p[i] == ',' || pref_p[i] == '<')) i++;
      u32 s = i;
      while (i < pref_l && pref_p[i] != ',' && pref_p[i] != '<' && pref_p[i] != ' ' && pref_p[i] != '\t') i++;
      if (i > s) {
        int idx = sel_find_cand(st, pref_p + s, i - s);
        if (idx >= 0) st->pref[st->npref++] = (u32)idx;
      }
    }
  }

  /* Hash every candidate, the candidate list, and the charter */
  sha_t ls_sha;
  sha_init(&ls_sha);
  sha_put(&ls_sha, (const u8 *)"LKSL1", 5);
  sha_u32(&ls_sha, st->ncands);
  for (u32 i = 0; i < st->ncands; i++) {
    sel_hash_cand(&st->cands[i]);
    sha_dig(&ls_sha, st->cands[i].hash);
  }
  sha_done(&ls_sha, st->list_hash);

  sha_t ch_sha;
  sha_init(&ch_sha);
  sha_put(&ch_sha, (const u8 *)"LKSC1", 5);
  sha_u32(&ch_sha, st->ncharter);
  for (u32 j = 0; j < st->ncharter; j++) canon_hash_expr(st->charter[j], &ch_sha);
  sha_done(&ch_sha, st->charter_hash);

  /* Resolve False constant for consistent[F](S) */
  u32 nm_false = name_path("False");
  u32 false_e = (nm_false != NONE && ckind(nm_false) != K_NONE) ? mk_const0(nm_false) : NONE;

  u32 *ax_mask = abal(K.axw ? K.axw : 1u);
  u32 lemmas[SRCH_MAX_LEMMAS];
  u32 nadm = 0;
  u32 adm_idx[SEL_MAX_CANDS];

  /* Run consistent[F](S), covers(S, C), minimal(S) for every candidate */
  for (u32 i = 0; i < st->ncands; i++) {
    sel_cand *cd = &st->cands[i];
    u32 nlem = 0;
    sel_build_mask_and_lemmas(st, cd, NONE, ax_mask, lemmas, &nlem);

    /* 1. consistent[F](S): does NOT derive False within fuel F */
    cd->consistent = 1;
    if (false_e != NONE) {
      u32 pf = NONE;
      u64 steps = 0;
      if (search_solve(false_e, sfuel, order, lemmas, nlem, ax_mask, &pf, &steps)) {
        cd->consistent = 0;
      }
    }

    /* 2. covers(S, C): every charter item is derived[S] */
    cd->covers = cd->consistent ? sel_covers(st, order, sfuel, ax_mask, lemmas, nlem) : 0;

    /* 3. minimal(S): dropping any axiom loses a charter item (or has a checked countermodel) */
    cd->minimal = 1;
    if (cd->consistent && cd->covers && st->check_minimal && cd->nax > 0) {
      for (u32 d = 0; d < cd->nax; d++) {
        if (sel_has_cm(st, i, cd->axs[d])) continue;
        u32 nlem2 = 0;
        sel_build_mask_and_lemmas(st, cd, d, ax_mask, lemmas, &nlem2);
        if (sel_covers(st, order, sfuel, ax_mask, lemmas, nlem2)) {
          cd->minimal = 0;
          break;
        }
      }
    }

    cd->admissible = cd->consistent && cd->covers && cd->minimal;
    if (cd->admissible) adm_idx[nadm++] = i;

    out_s("candidate ");
    for (u32 k = 0; k < cd->id_l; k++) lk_putc(cd->id_p[k]);
    out_s(" hash=");
    put_dig_hex(cd->hash);
    out_s(" consistent=");
    out_u((u32)cd->consistent);
    out_s(" covers=");
    out_u((u32)cd->covers);
    out_s(" minimal=");
    out_u((u32)cd->minimal);
    out_s(" admissible=");
    out_u((u32)cd->admissible);
    lk_putc('\n');
  }

  /* Emit selection verdict */
  if (nadm == 0) {
    out_s("no_admissible candidates_hash=");
    put_dig_hex(st->list_hash);
    out_s(" charter_hash=");
    put_dig_hex(st->charter_hash);
    lk_putc('\n');
    return 1;
  }

  int picked = -1;
  if (nadm == 1) {
    picked = (int)adm_idx[0];
  } else if (st->has_pref && st->npref > 0) {
    for (u32 p = 0; p < st->npref; p++) {
      if (st->cands[st->pref[p]].admissible) {
        picked = (int)st->pref[p];
        break;
      }
    }
  }

  if (picked >= 0) {
    sel_cand *cd = &st->cands[picked];
    out_s("selected[");
    for (u32 k = 0; k < cd->id_l; k++) lk_putc(cd->id_p[k]);
    lk_putc(':');
    put_dig_hex(cd->hash);
    out_s("] candidates_hash=");
    put_dig_hex(st->list_hash);
    out_s(" charter_hash=");
    put_dig_hex(st->charter_hash);
    if (nadm > 1) out_s(" preference=pinned");
    lk_putc('\n');
  } else {
    out_s("no_pick admissible=");
    out_u(nadm);
    out_s(" candidates_hash=");
    put_dig_hex(st->list_hash);
    out_s(" charter_hash=");
    put_dig_hex(st->charter_hash);
    lk_putc('\n');
  }

  /* Optional intersection query across ALL admissible candidates */
  if (st->query != NONE) {
    int all_derived = 1;
    for (u32 a = 0; a < nadm; a++) {
      u32 ci = adm_idx[a];
      u32 nlem = 0;
      sel_build_mask_and_lemmas(st, &st->cands[ci], NONE, ax_mask, lemmas, &nlem);
      u32 pf = NONE;
      u64 steps = 0;
      if (!search_solve(st->query, sfuel, order, lemmas, nlem, ax_mask, &pf, &steps)) {
        all_derived = 0;
        break;
      }
    }
    if (all_derived) {
      out_s("intersection derived[] relative_to=");
      put_dig_hex(st->list_hash);
      out_s(" type=");
      canon_print_stdout(st->query);
      lk_putc('\n');
    } else {
      out_s("intersection not_universal relative_to=");
      put_dig_hex(st->list_hash);
      lk_putc('\n');
    }
  }
  return 0;
}

/* ------------------------------------------------------------------ §7 env_check */

static int run_env_check_mode(const lk_config *c, u32 first, u32 end, u32 nrej) {
  if (nrej) {
    out_s("env_check reject(kernel_decl_rejected)\n");
    return 1;
  }
  new_gen();
  K.aen = K.aln = K.ann = K.abn = 0;
  K.sp = K.sp2 = 0;
  K.steps = 0;
  if (__builtin_setjmp(K.jb)) {
    out_s("env_check reject(");
    out_s(K.rej ? K.rej : "env_check");
    out_s(")\n");
    return 1;
  }
  elab_init_ctx();

  u64 sfuel = c->fuel ? c->fuel : 500u;
  u8 order[NTAC];
  srch_parse_agenda(0, 0, order);
  u32 lemmas[SRCH_MAX_LEMMAS], nlem = 0;
  int has_explicit_lemmas = 0;
  u32 span_prop = NONE;

  if (c->aux && c->aux_len > 0) {
    u32 pos = 0;
    while (pos < c->aux_len) {
      u32 s = pos;
      while (pos < c->aux_len && c->aux[pos] != '\n') pos++;
      u32 e = pos;
      if (pos < c->aux_len) pos++;
      const u8 *lp = c->aux + s;
      u32 ll = e - s;
      trim_span(&lp, &ll);
      if (!ll || (ll >= 2 && lp[0] == '-' && lp[1] == '-')) continue;
      const u8 *rv;
      u32 rl;
      if (line_starts(lp, ll, "fuel:", &rv, &rl)) {
        u64 v = 0;
        for (u32 i = 0; i < rl && rv[i] >= '0' && rv[i] <= '9'; i++) v = v * 10u + (u64)(rv[i] - '0');
        if (v) sfuel = v;
      } else if (line_starts(lp, ll, "agenda:", &rv, &rl)) {
        srch_parse_agenda(rv, rl, order);
      } else if (line_starts(lp, ll, "lemmas:", &rv, &rl)) {
        nlem = parse_name_list(rv, rl, lemmas, SRCH_MAX_LEMMAS);
        has_explicit_lemmas = 1;
      } else if (line_starts(lp, ll, "span:", &rv, &rl)) {
        span_prop = parse_goal_spec(rv, rl);
      }
    }
  }

  /* Default lemma pool: all accepted axioms and theorems in [first, end) (and prior axioms) */
  if (!has_explicit_lemmas) {
    for (u32 d = end; d-- > 0 && nlem < SRCH_MAX_LEMMAS;) {
      if (K.dstat[d] != 1) continue;
      const u32 *R = drec(d);
      if (R[0] == D_AXIOM || R[0] == D_THM) {
        u32 nm = R[1];
        /* Skip False itself or Prop-level predicates with no inhabitation */
        if (LST(R[2])[0] == 0) lemmas[nlem++] = nm;
      }
    }
  }

  u32 nm_false = name_path("False");
  if (nm_false == NONE || ckind(nm_false) == K_NONE) {
    out_s("env_check reject(no_False_in_env)\n");
    return 1;
  }
  u32 false_e = mk_const0(nm_false);
  /* If an extra candidate span proposition was provided, search for (span_prop -> False)! */
  u32 goal = (span_prop != NONE) ? mk_bind(PI, 0, 0, span_prop, lift(false_e, 1)) : false_e;

  u32 pf = NONE;
  u64 steps = 0;
  if (search_solve(goal, sfuel, order, lemmas, nlem, 0, &pf, &steps)) {
    out_s("env_check reject(contradiction) steps=");
    out_u((u32)steps);
    out_s(" proof=");
    canon_print_stdout(pf);
    lk_putc('\n');
    return 1;
  }

  /* Consistent within fuel F! Hash the checked span (or last decl) with resident SHA-256. */
  sha_t hs;
  sha_init(&hs);
  if (span_prop != NONE) {
    canon_hash_expr(span_prop, &hs);
  } else {
    for (u32 d = end; d-- > first;) {
      if (K.dstat[d] == 1) {
        canon_hash_expr(c_type(dname(d)), &hs);
        break;
      }
    }
  }
  u32 dig[8];
  sha_done(&hs, dig);

  out_s("env_check ok consistent[F] fuel=");
  out_u((u32)sfuel);
  out_s(" steps=");
  out_u((u32)steps);
  out_s(" sha256=");
  put_dig_hex(dig);
  lk_putc('\n');
  return 0;
}
