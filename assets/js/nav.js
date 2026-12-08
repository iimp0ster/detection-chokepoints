(() => {
  const menu = document.getElementById('mobile-menu');
  const openBtn = document.querySelector('.nav-hamburger');
  const closeBtn = document.getElementById('mobile-menu-close');
  if (!menu || !openBtn || !closeBtn) return;

  const main = document.getElementById('main-content');
  const nav = openBtn.closest('nav');
  let skip = document.querySelector('a[href="#main-content"]');
  if (main && !skip) {
    skip = document.createElement('a');
    skip.className = 'site-skip';
    skip.href = '#main-content';
    skip.textContent = 'Skip to content';
    nav.before(skip);
  }
  if (main) main.tabIndex = -1;

  const desktopTrends = nav.querySelector('.nav-trends-group > a');
  const desktopTrendsMenu = nav.querySelector('.nav-trends-menu');
  if (desktopTrends && desktopTrendsMenu) {
    // This is a disclosure of ordinary page links, with regular tab navigation.
    desktopTrends.removeAttribute('aria-haspopup');
    desktopTrends.removeAttribute('aria-expanded');
    desktopTrendsMenu.removeAttribute('role');
    desktopTrendsMenu.querySelectorAll('[role]').forEach((link) => link.removeAttribute('role'));
  }

  menu.setAttribute('role', 'dialog');
  menu.setAttribute('aria-modal', 'true');
  menu.setAttribute('aria-label', 'Site menu');
  const outside = [skip, nav, main, document.querySelector('.site-footer')].filter(Boolean);
  let isOpen = false;
  const desktop = window.matchMedia('(min-width: 901px)');

  const setOpen = (open, returnFocus = false) => {
    isOpen = open;
    menu.classList.toggle('is-open', open);
    document.body.classList.toggle('menu-open', open);
    menu.inert = !open;
    outside.forEach((element) => { element.inert = open; });
    if (open) {
      menu.setAttribute('aria-hidden', 'false');
      closeBtn.focus();
    } else if (returnFocus) {
      const trigger = desktop.matches ? nav.querySelector('.nav-logo') : openBtn;
      trigger?.focus();
    }
    if (!open) menu.setAttribute('aria-hidden', 'true');
    openBtn.setAttribute('aria-expanded', String(open));
  };
  setOpen(false);

  openBtn.addEventListener('click', () => setOpen(true));
  closeBtn.addEventListener('click', () => setOpen(false, true));

  // Trends accordion
  const trendsToggle = document.getElementById('m-trends-toggle');
  const trendsPanel = document.getElementById('m-trends-panel');
  if (trendsToggle && trendsPanel) {
    if (desktopTrends) {
      const overview = document.createElement('a');
      overview.className = 'm-sub';
      overview.href = desktopTrends.href;
      overview.textContent = 'Trends overview';
      trendsPanel.prepend(overview);
    }
    trendsToggle.addEventListener('click', () => {
      const expanded = trendsToggle.getAttribute('aria-expanded') === 'true';
      trendsToggle.setAttribute('aria-expanded', String(!expanded));
      trendsPanel.classList.toggle('is-open', !expanded);
    });
  }

  menu.addEventListener('click', (e) => {
    if (e.target.closest('a')) setOpen(false, true);
  });
  document.addEventListener('keydown', (e) => {
    if (!isOpen) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      setOpen(false, true);
    }
    if (e.key !== 'Tab') return;

    const controls = [...menu.querySelectorAll('a[href], button:not([disabled])')]
      .filter((control) => control.getClientRects().length > 0);
    const first = controls[0];
    const last = controls.at(-1);
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  });
  desktop.addEventListener('change', () => {
    if (desktop.matches && isOpen) setOpen(false, true);
  });
  document.documentElement.classList.add('nav-enhanced');
})();
