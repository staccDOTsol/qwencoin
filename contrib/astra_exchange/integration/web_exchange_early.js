(() => {
  'use strict';
  let action = null, pending = null;
  const timerMs = 900;
  const capture = (root) => {
    const tabs = Array.from(root.querySelectorAll('.x-ex-tabs a[data-exchange-view]'));
    const items = ['catalog','ref','empty','book','prices'].map(x=>root.querySelector('#x-ex-'+x)).filter(Boolean);
    const words = ['orders-title','status','caption'].map(x=>root.querySelector('#x-ex-'+x)).filter(Boolean);
    return {tabs,items,words,aria:tabs.map(x=>x.getAttribute('aria-current')),hidden:items.map(x=>x.hidden),text:words.map(x=>x.textContent)};
  };
  function cancel(restore) {
    if (!pending) return;
    const old=pending; pending=null; clearTimeout(old.timer);
    delete old.root.dataset.pendingView;
    if(!restore)return;
    const s=old.before;
    s.tabs.forEach((x,i)=>s.aria[i]===null?x.removeAttribute('aria-current'):x.setAttribute('aria-current',s.aria[i]));
    s.items.forEach((x,i)=>{x.hidden=s.hidden[i]});
    s.words.forEach((x,i)=>{x.textContent=s.text[i]});
  }
  function paint(root,view,before) {
    root.dataset.pendingView=view;
    before.tabs.forEach(a=>a.dataset.exchangeView===view?a.setAttribute('aria-current','page'):a.removeAttribute('aria-current'));
    before.items.forEach(a=>a.hidden=!(a.id==='x-ex-catalog'&&view==='spot'));
    for(const el of before.words){
      if(el.id==='x-ex-status')el.textContent='Opening '+(view==='derivatives'?'derivatives':'spot')+'…';
      if(el.id==='x-ex-orders-title')el.textContent=view==='derivatives'?'Derivatives order books':'Executable order books';
      if(el.id==='x-ex-caption')el.textContent=view==='derivatives'?'Derivatives · Live orders not enabled':'Prices and liquidity shown separately';
    }
  }
  document.addEventListener('click',ev=>{
    if(action || ev.defaultPrevented || ev.button!==0 || ev.ctrlKey || ev.metaKey || ev.altKey || ev.shiftKey)return;
    const a=ev.target instanceof Element?ev.target.closest('#x-exchange .x-ex-tabs a[data-exchange-view]'):null;
    if(!a || a.hasAttribute('download') || a.target && a.target!=='_self')return;
    const next=a.dataset.exchangeView;
    if(next!=='spot'&&next!=='derivatives')return;
    const target=new URL(a.href,location.href);
    if(target.origin!==location.origin || target.pathname!=='/graph/exchange' ||
       (target.searchParams.get('view')==='derivatives')!==(next==='derivatives'))return;
    const root=a.closest('#x-exchange');
    if(!root)return;
    ev.preventDefault();
    if(pending?.next===next)return;
    cancel(true);
    if(root.dataset.view===next)return;
    const before=capture(root);
    paint(root,next,before);
    const entry={root,next,before,url:target.href,timer:null};
    entry.timer=setTimeout(()=>{
      if(pending!==entry)return;
      cancel(false);
      location.assign(entry.url);
    },timerMs);
    pending=entry;
  },true);
  window.addEventListener('pagehide',()=>cancel(false));
  window.addEventListener('popstate',()=>cancel(true));
  window.__astraExchangeEarly={
    ready:()=>Boolean(action),
    accept(fn) {
      if(typeof fn!=='function'||action)return false;
      action=fn;
      if(!pending)return false;
      const old=pending;cancel(false);
      try{action(old.next);}
      catch(e){location.assign(old.url);}
      return true;
    }
  };
})();
