/* Search standard entries and research from the public catalog inventory. */
(() => {
  'use strict';

  const grid = document.getElementById('chokepoints-grid');
  const controls = document.getElementById('catalog-controls');
  if (!grid || !controls || !window.Fuse) return;

  const search = document.getElementById('search-input');
  const count = document.getElementById('results-count');
  const empty = document.getElementById('no-results');
  const support = document.getElementById('catalog-research-profiles');
  const tacticChips = [...controls.querySelectorAll('[data-filter="tactic"]')];
  const priorityChips = [...controls.querySelectorAll('[data-filter="priority"]')];

  function catalogCards(section) {
    return [...section.querySelectorAll('.chokepoint-card')].map(element => ({
      element,
      slug: element.querySelector('.card-link').getAttribute('href').split('/').filter(Boolean).at(-1)
    }));
  }

  const cards = catalogCards(grid);
  const researchGroups = [...support.querySelectorAll('[data-catalog-group]')].map(section => ({
    section, cards: catalogCards(section)
  }));
  const data = window.CHOKEPOINTS_DATA || [];
  const catalogBySlug = new Map(data.map(row => [row.slug, row]));
  const fuse = new Fuse(data, {
    threshold: 0.3,
    ignoreLocation: true,
    minMatchCharLength: 2,
    keys: [
      { name: 'name', weight: 4 },
      { name: 'mitreIds', weight: 3 },
      { name: 'description', weight: 2 },
      { name: 'constant', weight: 2 },
      { name: 'tactics', weight: 1.5 },
      { name: 'keywords', weight: 1.5 },
      { name: 'techniques', weight: 1.2 },
      { name: 'variationNames', weight: 1.5 },
      { name: 'prerequisites', weight: 0.8 },
    ],
  });

  const params = new URLSearchParams(location.search);
  function restore(chips, key) {
    const requested = params.get(key);
    return chips.some(chip => chip.dataset.value === requested) ? requested : 'all';
  }

  let tactic = restore(tacticChips, 'tactic');
  let priority = restore(priorityChips, 'priority');
  search.value = params.get('q') || '';

  function markChips(chips, value) {
    for (const chip of chips) {
      const selected = chip.dataset.value === value;
      chip.classList.toggle('active', selected);
      chip.setAttribute('aria-pressed', String(selected));
    }
  }

  function render() {
    const query = search.value.trim();
    const matches = query.length >= 2 ? new Set(fuse.search(query).map(result => result.item.slug)) : null;
    let visible = 0;
    for (const {element, slug} of cards) {
      const tactics = catalogBySlug.get(slug)?.tactics || [element.dataset.tactic || ''];
      const selected = (tactic === 'all' || tactics.some(name => name.toLowerCase().replace(/\s+/g, '-') === tactic))
        && (priority === 'all' || element.dataset.priority === priority)
        && (!matches || matches.has(slug));
      element.hidden = !selected;
      if (selected) visible++;
    }

    let researchVisible = 0;
    const summary = [(visible === cards.length ? String(visible) : visible + ' of ' + cards.length) + ' chokepoints'];
    for (const {section, cards: groupCards} of researchGroups) {
      let groupVisible = 0;
      for (const {element, slug} of groupCards) {
        element.hidden = Boolean(matches && !matches.has(slug));
        if (!element.hidden) groupVisible++;
      }
      section.hidden = groupVisible === 0;
      researchVisible += groupVisible;
      if (groupVisible) {
        const profile = section.dataset.catalogGroup === 'behavioral-research';
        const singular = profile ? 'behavioral research profile' : 'infrastructure research entry';
        const plural = profile ? 'behavioral research profiles' : 'infrastructure research entries';
        summary.push(groupVisible + ' ' + (groupVisible === 1 ? singular : plural));
      }
    }
    support.hidden = researchVisible === 0;
    empty.hidden = visible + researchVisible > 0;
    count.textContent = summary.join(' · ');
    markChips(tacticChips, tactic);
    markChips(priorityChips, priority);

    const url = new URL(location.href);
    for (const [key, value] of [['q', query], ['tactic', tactic], ['priority', priority]]) {
      if (value && value !== 'all') url.searchParams.set(key, value);
      else url.searchParams.delete(key);
    }
    history.replaceState(null, '', url);
  }

  let searchTimer;
  search.addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(render, 150);
  });
  for (const chip of tacticChips) chip.addEventListener('click', () => { tactic = chip.dataset.value; render(); });
  for (const chip of priorityChips) chip.addEventListener('click', () => { priority = chip.dataset.value; render(); });
  document.getElementById('clear-search').addEventListener('click', () => {
    search.value = '';
    tactic = 'all';
    priority = 'all';
    render();
    search.focus();
  });
  document.addEventListener('keydown', event => {
    if (event.key === '/' && !document.body.classList.contains('menu-open')
        && !document.activeElement.matches('input, textarea, [contenteditable], select')) {
      event.preventDefault();
      search.focus();
      search.select();
    }
    if (event.key === 'Escape' && document.activeElement === search) search.blur();
  });

  render();
  controls.hidden = false;
})();
