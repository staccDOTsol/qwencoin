(() => {
  'use strict';
  const root = document.getElementById('x-exchange');
  if (!root) return;
  const get = id => document.getElementById('x-ex-' + id);
  const menu = get('market'), status = get('status'), book = get('book');
  const derivatives = root.dataset.view === 'derivatives';
  let req = 0, historyCursor = null;
  async function read(path) {
    if (derivatives) path += (path ? '&' : '?') + 'view=derivatives';
    const response = await fetch('/graph/exchange.json' + path, {cache:'no-store'});
    if (!response.ok) throw Error('Exchange unavailable');
    return response.json();
  }
  const empty = (el) => { el.textContent=''; };
  function rows(side, values) {
    const box = get(side); empty(box);
    for (const item of (Array.isArray(values) ? values : []).slice(0, 15)) {
      const [price, quantity] = Array.isArray(item) ? item : [item.price, item.qty ?? item.quantity];
      if (price == null || quantity == null) continue;
      const row = document.createElement('p');
      row.textContent = String(price) + ' · ' + String(quantity);
      box.append(row);
    }
    if (!box.children.length) box.textContent = '—';
  }
  async function refresh() {
    const mine = ++req, priceView = get('prices'), symbol = menu.value;
    if (!symbol) { book.hidden = priceView.hidden = true; return; }
    try {
      const [r, all] = await Promise.all([
        read('?symbol=' + encodeURIComponent(symbol)),
        derivatives ? read('') : Promise.resolve(null),
      ]);
      if (mine !== req) return;
      const metadata = all && all.instruments.find(x => x.symbol === symbol);
      priceView.hidden = !metadata;
      if (metadata) {
        priceView.textContent = 'Index ' + (metadata.index ?? '—') + ' · Mark ' +
            (metadata.mark ?? '—') + ' · Last ' + (metadata.last ?? '—');
      }
      const b = r.book || r.data || r;
      rows('bids', b.bids); rows('asks', b.asks);
      book.hidden = false;
      historyCursor = b.cursor ?? r.cursor ?? b.seq;
      status.textContent = historyCursor == null ? 'Order book' : 'Book #' + historyCursor;
    } catch (err) {
      if (mine === req) { book.hidden = priceView.hidden = true; status.textContent = err.message; }
    }
  }
  menu.addEventListener('change', refresh);
  read('').then(r => {
    const markets = Array.isArray(r) ? r : r.instruments || r.markets || r.data || [];
    const symbols = Array.isArray(markets) ? markets : Object.keys(markets);
    let matched = false;
    for (const item of symbols) {
      const symbol = typeof item === 'string' ? item : item.symbol;
      if (typeof symbol !== 'string') continue;
      const opt = document.createElement('option');
      opt.value = symbol;
      opt.textContent = symbol;
      menu.append(opt);
      if (!matched && root.dataset.asset && (symbol === root.dataset.asset || symbol.startsWith(root.dataset.asset+'-') || symbol.startsWith(root.dataset.asset+'/'))) {
        menu.value = symbol; matched = true;
      }
    }
    if (!menu.options.length) { menu.disabled = true; status.textContent = 'No markets listed'; }
    else {
      if (root.dataset.asset && !matched) {
        menu.selectedIndex = -1;
        status.textContent = 'Select another market';
      }
      refresh(); setInterval(refresh, 2000);
    }
  }).catch(err => { menu.disabled = true; status.textContent = err.message; });
})();
