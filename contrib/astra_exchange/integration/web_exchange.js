(() => {
  'use strict';
  const root = document.getElementById('x-exchange');
  if (!root) return;
  const get = id => document.getElementById('x-ex-' + id);
  const menu = get('market'), status = get('status'), book = get('book');
  const derivative = root.dataset.view === 'derivatives';
  const pollsEvery = 2000, catalogEvery = 60_000;
  const format = new Intl.NumberFormat();
  let catalog = new Map(), catalogAt = 0, controller, timer, bookKey = null, failures = 0;
  const asBig = x => typeof x === 'string' && /^\d{1,128}$/.test(x) ? BigInt(x) : null;
  const num = x => x == null ? '—' : format.format(x);
  const put = (el, s) => { if (el.textContent !== s) el.textContent = s; };
  const positive = x => x !== null && x > 0n;
  function reset() { bookKey = null; book.hidden = get('prices').hidden = true; put(get('cursor'), '—'); }
  function emptyState(title, note, statusText) {
    reset(); get('empty').hidden = false;
    put(get('empty-title'), title); put(get('empty-note'), note); put(status, statusText);
  }
  async function read(symbol, signal) {
    const q = new URLSearchParams();
    if (symbol) q.set('symbol', symbol);
    if (derivative) q.set('view', 'derivatives');
    const response = await fetch('/graph/exchange.json' + (q.size ? '?' + q : ''), {cache:'no-store', signal});
    if (!response.ok) throw new Error(response.status === 404 ? 'Market not listed' : 'Exchange unavailable');
    return response.json();
  }
  function installMarkets(data) {
    const previous = menu.value, asset = root.dataset.asset, selected = new URL(location.href).searchParams.get('market');
    const rows = Array.isArray(data.instruments) ? data.instruments : [];
    const next = new Map(rows.filter(m => m && typeof m.symbol === 'string').map(m => [m.symbol, m]));
    const optionsChanged = next.size !== catalog.size || Array.from(next.keys()).some((sym, i) => menu.options[i + 1]?.value !== sym);
    catalog = next;
    if (optionsChanged) {
      const options = document.createDocumentFragment(), choose = document.createElement('option');
      choose.value = ''; choose.textContent = 'Select executable market'; options.append(choose);
      for (const sym of catalog.keys()) {
        const option = document.createElement('option'); option.value = option.textContent = sym; options.append(option);
      }
      menu.replaceChildren(options);
    }
    const related = [...catalog.keys()].find(sym => sym === asset || sym.startsWith(asset + '/') || sym.startsWith(asset + '-'));
    menu.value = (catalog.has(previous) && previous) || (catalog.has(selected) && selected) ||
           (asset ? related || '' : catalog.keys().next().value || '');
    menu.disabled = !catalog.size;
  }
  function parsed(xs) {
    return (Array.isArray(xs) ? xs : []).slice(0, 15).map(x => {
      if (!Array.isArray(x) || x.length !== 2) return null;
      const p = asBig(x[0]), q = asBig(x[1]);
      return positive(p) && positive(q) ? [p, q] : null;
    }).filter(Boolean);
  }
  function levels(side, list, max) {
    const frag = document.createDocumentFragment();
    for (const [p, q] of list) {
      const li = document.createElement('li'); li.className = 'x-ex-level';
      li.style.setProperty('--depth', (Number(q * 1000n / max) / 10) + '%');
      const price = document.createElement('span'), qty = document.createElement('span');
      price.textContent = num(p); qty.textContent = num(q); li.append(price, qty); frag.append(li);
    }
    if (!list.length) {
      const li = document.createElement('li'); li.className = 'x-ex-no-levels'; li.textContent = 'No ' + side; frag.append(li);
    }
    get(side).replaceChildren(frag);
    put(get(side === 'bids' ? 'bid-count' : 'ask-count'), list.length + (list.length === 1 ? ' level' : ' levels'));
  }
  function paint(data, symbol) {
    const cursor = typeof data.cursor === 'string' && data.cursor ? data.cursor : null;
    const metadata = catalog.get(symbol);
    get('prices').hidden = !derivative;
    get('index-cadence').hidden = !derivative;
    if (derivative) for (const name of ['index','mark','last']) put(get(name), num(asBig(metadata?.[name])));
    book.hidden = false; get('empty').hidden = true;
    put(status, cursor ? 'Book #' + cursor : 'Book available');
    put(get('cursor'), cursor ?? '—');
    const key = JSON.stringify([symbol, cursor, data.bids, data.asks]);
    if (key === bookKey) return;
    bookKey = key;
    const bids = parsed(data.bids), asks = parsed(data.asks);
    const max = [...bids, ...asks].reduce((max, [,q]) => q > max ? q : max, 1n);
    levels('bids', bids, max); levels('asks', asks, max);
    const spread = bids.length && asks.length && asks[0][0] >= bids[0][0] ? asks[0][0] - bids[0][0] : null;
    put(get('spread'), num(spread)); get('spread-unit').hidden = spread == null;
    put(get('spread-unit'), spread === 1n ? 'tick' : 'ticks');
  }
  async function refresh({catalogNow=false, foreground=false}={}) {
    clearTimeout(timer);
    if (document.hidden) return;
    if (controller) controller.abort();
    const ac = new AbortController();
    controller = ac;
    const timed = setTimeout(() => ac.abort(), 6500);
    if (foreground) reset();
    try {
      if (catalogNow || performance.now() - catalogAt >= catalogEvery) {
        installMarkets(await read('', ac.signal)); catalogAt = performance.now();
      }
      if (!catalog.size) {
        const haveRefs=root.dataset.haveReferences==='true';
        emptyState('No executable order book',
          haveRefs?'Price references do not imply liquidity.':'Pools and OTC are separate venues.',
          haveRefs?'References shown above':'No executable listings');
      } else if (!menu.value) {
        emptyState('Select a market', 'This asset has no listing here.', 'No matching market');
      } else {
        const symbol = menu.value; const data = await read(symbol, ac.signal);
        if (ac.signal.aborted || controller !== ac) return;
        paint(data, symbol);
      }
      failures = 0;
    } catch (err) {
      if (controller !== ac) return;
      failures++;
      emptyState(err.name === 'AbortError' ? 'Exchange unavailable' : err.message, 'Refresh markets or explore pools.', 'No current snapshot');
    } finally {
      clearTimeout(timed);
      if (controller === ac) {
        controller = null;
        if (!document.hidden) timer = setTimeout(() => refresh({catalogNow: !catalog.size || !!failures}), failures ? Math.min(30_000, pollsEvery * 2 ** Math.min(failures, 3)) : catalog.size ? pollsEvery : catalogEvery);
      }
    }
  }
  menu.addEventListener('change', () => {
    const url = new URL(location.href);
    if (menu.value) url.searchParams.set('market', menu.value); else url.searchParams.delete('market');
    history.replaceState(null, '', url);
    put(status, 'Loading order book…'); refresh({foreground: true});
  });
  get('refresh').addEventListener('click', () => refresh({catalogNow: true}));
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      clearTimeout(timer);
      if (controller) { const old = controller; controller = null; old.abort(); }
    } else refresh({catalogNow: !catalog.size});
  });
  refresh({catalogNow: true});
})();

(() => {
  'use strict';
  const $ = (id) => document.getElementById('x-ex-'+id);
  const section=$('ref'), base=$('base'), quote=$('quote');
  if (!section || document.getElementById('x-exchange')?.dataset.view !== 'spot') return;
  const get=async (args='')=>{
    const r=await fetch('/graph/exchange.json?view=catalog'+args,{cache:'no-store'});
    if(!r.ok) throw Error('References unavailable');
    return r.json();
  };
  function options(select, assets){
    select.replaceChildren();
    for (const a of assets) {
      const el=document.createElement('option');
      el.value=a.asset_id;
      el.textContent=a.ticker;
      select.append(el);
    }
  }
  const safeTxt=(x)=>typeof x==='string'?x:'';
  let cat, req=0;
  function selected(){
    const a=cat.assets[base.value], b=cat.assets[quote.value];
    return [a,b];
  }
  async function refresh(){
    const mine=++req;
    const [a,b]=selected();
    const direct = cat.markets.find(x => x.base.asset_id===a?.asset_id);
    const usd = a?.ticker==='BTC' ? cat.usd_rate : direct?.usd_display;
    const shown=usd?.freshness==='stale'||usd?.freshness==='future' ? '' : (usd?.price_display || usd?.display);
    $('ref-price').textContent=shown ? '≈ $'+shown+' / '+a.ticker : 'USD quote unavailable';
    $('ref-state').textContent='';
    $('ref-source').textContent='';
    $('ref-link').hidden=true;
    if (!a || !b || a.asset_id===b.asset_id){$('ref-state').textContent='Choose different assets';return;}
    try {
      const akeys=encodeURIComponent(a.asset_id), bkeys=encodeURIComponent(b.asset_id);
      const r=await get('&base='+akeys+'&quote='+bkeys);
      if(mine!==req)return;
      const q=r.reference || r.known_indicative || (b.ticker==='BTC' ? direct?.reference : null);
      const pts=[];
      if (q && typeof q.price_display==='string') {
        const uq=safeTxt(q.quote_unit)||b.ticker;
        pts.push(q.price_display+' '+uq+' / '+a.ticker);
        if(q.freshness)pts.push(q.freshness);
        if(q.observed_at)pts.push(new Date(q.observed_at*1000).toISOString().slice(0,16)+'Z');
        const src=safeTxt(q.source);
        if(src && src.startsWith('/') && !src.startsWith('//')){
          $('ref-link').href=src;$('ref-link').hidden=false;
        } else if (src) pts.push(src);
      }
      if(shown && marketRateLabel(cat))pts.push(marketRateLabel(cat));
      const fx=cat.usd_rate;
      if(shown && fx?.price_display) pts.push('BTC/USD '+fx.price_display+' ('+
        (fx.assurance==='verified'?'verified':'venue indication')+
        (fx.observed_at?', '+new Date(fx.observed_at*1000).toISOString().slice(0,16)+'Z':'')+')');
      if (r.reason && !r.reference) pts.push(r.reason);
      $('ref-source').textContent=pts.join(' · ')||'No BTC reference';
      const available=r.route_executable?'Route available':r.listed?'Listed · No verified liquidity':'Reference · Not executable';
      const label=r.reference?'Verified price':q?'Indicative only':'No verified BTC quote';
      $('ref-state').textContent=label+' · '+available;
    } catch(err){if(mine===req)$('ref-state').textContent=err.message;}
  }
  function marketRateLabel(c){return c.usd_status==='available'?'USD conversion is presentation only':'';}
  get().then(c => {
    cat=c;
    const assets=Object.values(cat.assets||{}).sort((a,b)=>a.ticker.localeCompare(b.ticker));
    if (assets.length<2 || !(cat.markets||[]).length) return;
    options(base,assets); options(quote,assets);
    const preferred=document.getElementById('x-exchange')?.dataset.asset;
    base.value=assets.find(a=>a.ticker===preferred)?.asset_id || cat.markets[0].base.asset_id;
    const quoteParam=new URL(location.href).searchParams.get('quote');
    quote.value=assets.find(a=>a.ticker===quoteParam)?.asset_id || assets.find(a=>a.ticker==='BTC')?.asset_id || assets[0].asset_id;
    const root=document.getElementById('x-exchange');
    root.dataset.haveReferences='true';
    $('caption').textContent='Indicative references · Separate order books';
    if(!$('empty').hidden){$('empty-title').textContent='No executable order book';$('empty-note').textContent='Price references do not imply liquidity.';}
    section.hidden=false;refresh();
  }).catch(()=>{});
  base.addEventListener('change',refresh);quote.addEventListener('change',refresh);
})();
