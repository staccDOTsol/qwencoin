(() => {
  'use strict';
  const root = document.getElementById('x-exchange');
  if (!root) return;
  const get = id => document.getElementById('x-ex-' + id);
  const menu = get('market'), status = get('status'), book = get('book');
  let derivative = root.dataset.view === 'derivatives';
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
  function applyView(next, changeHistory) {
    if (next === derivative) return;
    derivative = next;
    root.dataset.view = derivative ? 'derivatives' : 'spot';
    if (controller) { const prev=controller; controller=null; prev.abort(); }
    clearTimeout(timer); catalog=new Map(); catalogAt=0; failures=0;
    menu.replaceChildren(new Option('Select executable market',''));
    menu.disabled=true;
    reset();get('empty').hidden=true;get('index-cadence').hidden=true;
    get('catalog').hidden=derivative;
    if (derivative) get('ref').hidden=true;
    root.querySelectorAll('.x-ex-tabs a').forEach((a,i)=>i===Number(derivative)?a.setAttribute('aria-current','page'):a.removeAttribute('aria-current'));
    put(get('orders-title'),derivative?'Derivatives order books':'Executable order books');
    put(status,'Checking order-book listings…');
    put(get('caption'),derivative?'Derivatives · Live orders not enabled':'Prices and liquidity shown separately');
    if(changeHistory) {
      const url=new URL(location.href);
      if(derivative)url.searchParams.set('view','derivatives');else url.searchParams.delete('view');
      url.searchParams.delete('market');url.hash='';
      history.pushState(null,'',url);
    }
    window.dispatchEvent(new CustomEvent('astra-exchange-view'));
    refresh({catalogNow:true});
  }
  root.querySelectorAll('.x-ex-tabs a').forEach((a,i)=>a.addEventListener('click',ev=>{
    if(ev.defaultPrevented||ev.button!==0||ev.metaKey||ev.ctrlKey||ev.altKey||ev.shiftKey)return;
    ev.preventDefault();
    applyView(Boolean(i),true);
  }));
  window.addEventListener('popstate',()=>applyView(new URL(location.href).searchParams.get('view')==='derivatives',false));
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
  const recovered = window.__astraExchangeEarly?.accept(v=>applyView(v==='derivatives',true));
  if(!recovered)refresh({catalogNow: true});
})();

(() => {
  'use strict';
  const $ = (id) => document.getElementById('x-ex-'+id);
  const section=$('ref'), base=$('base'), quote=$('quote');
  const root=document.getElementById('x-exchange');
  if (!section || !root) return;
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
  function hydrateCatalog(c) {
    const placeholder=$('catalog-wait');
    if(!placeholder || !Array.isArray(c.native_pairs)) return;
    const list=document.createElement('ul');list.className='x-ex-catalog-list';
    const valid=x=>typeof x==='string'&&/^[A-Z0-9][A-Z0-9._-]{0,47}$/.test(x);
    const numeric=x=>typeof x==='string'&&/^\d{1,30}(?:\.\d{1,30})?$/.test(x);
    const seen=new Set();
    for(const row of c.native_pairs.slice(0,50)) {
      const a=row?.base?.ticker,b=row?.quote?.ticker,px=row?.reference?.price_display;
      if(!valid(a)||!valid(b)||a===b||!numeric(px)||seen.has(a+'/'+b))continue;
      seen.add(a+'/'+b);
      const item=document.createElement('li'), anchor=document.createElement('a'), label=document.createElement('strong');
      const p=document.createElement('span'), desc=document.createElement('small');
      const url=new URL('/graph/exchange',location.origin);
      url.searchParams.set('asset',a);url.searchParams.set('quote',b);url.hash='x-ex-ref';
      anchor.href=url.pathname+url.search+url.hash;anchor.dataset.referencePair=a+'/'+b;label.textContent=a+'/'+b;
      const usd=row?.usd_display?.price_display;
      p.textContent=c.usd_status==='available'&&numeric(usd)?'≈ $'+usd+' / '+a:px+' '+b+' / '+a;
      desc.textContent=(row.reference.assurance==='verified'?'Verified reference':'Indicative reference')+' · not an executable quote';
      anchor.append(label,p,desc);item.append(anchor);list.append(item);
    }
    if(!list.children.length){placeholder.textContent='No sourced price references are currently available.';return;}
    const age=Math.max(0,Math.floor(Date.now()/1000)-Number(c.as_of||0));
    if(age>90){placeholder.textContent='Price references are temporarily unavailable.';return;}
    placeholder.textContent='Source-backed references, not order-book liquidity. Snapshot '+age+'s ago';
    $('catalog').dataset.asof=String(c.as_of);
    placeholder.id='x-ex-snapshot-age';
    placeholder.after(list);
  }
  let loading=false,attempts=0;
  function openReferences(){
  if(root.dataset.view!=='spot')return;
  if(cat){section.hidden=false;return;}
  if(loading)return;loading=true;
  get().then(c => {
    cat=c;hydrateCatalog(c);
    const assets=Object.values(cat.assets||{}).sort((a,b)=>a.ticker.localeCompare(b.ticker));
    if (assets.length<2 || !(cat.markets||[]).length) return;
    options(base,assets); options(quote,assets);
    const preferred=document.getElementById('x-exchange')?.dataset.asset;
    base.value=assets.find(a=>a.ticker===preferred)?.asset_id || cat.markets[0].base.asset_id;
    const quoteParam=new URL(location.href).searchParams.get('quote');
    quote.value=assets.find(a=>a.ticker===quoteParam)?.asset_id || assets.find(a=>a.ticker==='BTC')?.asset_id || assets[0].asset_id;
    root.dataset.haveReferences='true';
    $('caption').textContent='Indicative references · Separate order books';
    if(!$('empty').hidden){$('empty-title').textContent='No executable order book';$('empty-note').textContent='Price references do not imply liquidity.';}
    if(root.dataset.view==='spot'){section.hidden=false;refresh();}
  }).catch(()=>{const w=$('catalog-wait');if(w)w.textContent='Price references are temporarily unavailable.';if(++attempts<4)setTimeout(openReferences,1000*attempts);}).finally(()=>{loading=false;});
  }
  setInterval(()=>{
    if(root.dataset.view!=='spot'||document.hidden)return;
    const card=$('catalog'),stamp=Number(card.dataset.asof||0), list=card.querySelector('.x-ex-catalog-list');
    if(!stamp||!list)return;
    const age=Math.max(0,Math.floor(Date.now()/1000)-stamp);
    if(age<90)return;
    const note=$('snapshot-age');
    if(note){note.id='x-ex-catalog-wait';note.textContent='Refreshing price references…';}
    list.remove();card.dataset.asof='0';cat=null;attempts=0;section.hidden=true;openReferences();
  },5000);
  window.addEventListener('astra-exchange-view',openReferences);
  openReferences();
  base.addEventListener('change',refresh);quote.addEventListener('change',refresh);
})();
