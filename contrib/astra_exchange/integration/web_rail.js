(() => {
  const toggle = document.getElementById('x-rail-toggle');
  const rail = document.getElementById('x-desktop-rail');
  if (!toggle || !rail) return;
  const shell = rail.parentElement;
  const main = toggle.parentElement;
  const row = main.querySelector(':scope > .x-top .x-top-row');
  if (row) row.prepend(toggle);
  const large = window.matchMedia('(min-width: 681px)');
  const key = 'aichat.site.rail';
  let closed = false;
  try { closed = localStorage.getItem(key) === 'closed'; } catch {}
  const label = toggle.querySelector('span');
  function sync() {
    const hidden = large.matches && closed;
    if (hidden && rail.contains(document.activeElement)) toggle.focus();
    rail.inert = hidden;
    if (hidden) rail.setAttribute('aria-hidden', 'true');
    else rail.removeAttribute('aria-hidden');
    shell.toggleAttribute('data-rail-collapsed', hidden);
    toggle.setAttribute('aria-expanded', String(!hidden));
    const verb = hidden ? 'Show navigation' : 'Hide navigation';
    toggle.setAttribute('aria-label', verb);
    toggle.title = verb;
    label.textContent = hidden ? 'Show menu' : 'Hide menu';
  }
  function set(next, explicit = false) {
    closed = next;
    try { localStorage.setItem(key, closed ? 'closed' : 'open'); } catch {}
    sync();
    if (!closed && explicit) {
      const link = rail.querySelector('summary');
      if (link) link.focus({preventScroll: true});
    }
  }
  toggle.hidden = false;
  sync();
  toggle.addEventListener('click', () => set(!closed, true));
  rail.addEventListener('keydown', event => {
    if (event.key !== 'Escape' || event.defaultPrevented || !large.matches) return;
    event.preventDefault();
    set(true);
    toggle.focus({preventScroll: true});
  });
  large.addEventListener('change', sync);
  window.addEventListener('storage', event => {
    if (event.key !== key) return;
    closed = event.newValue === 'closed';
    sync();
  });
})();
