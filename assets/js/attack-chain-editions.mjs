export function selectComparison(series, filters) {
  const { manifest, editions } = series;
  const { earlier, later, mode, subject, technique, route, surface, evidenceKind } = filters;
  const ordered = manifest.sequence.indexOf(earlier) < manifest.sequence.indexOf(later);
  const selected = [editions[earlier], editions[later]].filter(Boolean);
  const pair = manifest.comparison.pairs.find((entry) => entry.earlier === earlier && entry.later === later);
  const rule = pair?.modes[mode];
  const fixed = mode === 'fixed';
  const earlierSubjects = new Set(editions[earlier]?.population.map((entry) => entry.id));
  const common = new Set(editions[later]?.population.filter((entry) => earlierSubjects.has(entry.id)).map((entry) => entry.id));
  const subjects = new Map(selected.flatMap((edition) => edition.population)
    .filter((entry) => !fixed || common.has(entry.id)).map((entry) => [entry.id, entry.name]));
  const active = selected.length === 2 && ordered && rule?.eligibility === 'qualitative' && (!fixed || common.size > 0);
  const scopeFiltered = Boolean(fixed || subject || route || surface || evidenceKind);
  const records = [];

  if (active) {
    for (const edition of selected) {
      for (const record of edition.records ?? []) {
        if ((subject && record.subject !== subject)
          || (fixed && (!record.cohortEvidence || !common.has(record.subject)))) continue;
        const relations = record.relationships.map((relationship, index) => ({ relationship, index }))
          .filter(({ relationship }) => {
            if (route && relationship.route !== route) return false;
            if (technique && !relationship.techniques.includes(technique)) return false;
            return !(surface || evidenceKind) || relationship.surfaces.some((item) =>
              (!surface || item.id === surface) && (!evidenceKind || item.kind === evidenceKind));
          });
        if (relations.length) records.push({ edition: edition.id, record, relations });
      }
    }
  }

  const rows = active ? manifest.comparison.techniques.filter((id) => !technique || id === technique)
    .map((id) => {
      const name = selected.map((edition) => edition.memberships?.[id]?.name || edition.techniques?.[id]?.name)
        .find(Boolean) || id;
      return {
        id, name,
        cells: selected.map((edition) => {
          const evidence = records.filter((item) => item.edition === edition.id
            && item.relations.some(({ relationship }) => relationship.techniques.includes(id)));
          const membership = edition.memberships?.[id];
          const coverage = edition.membershipCoverage;
          const denominator = coverage?.subjects.filter((member) =>
            (!fixed || common.has(member)) && (!subject || member === subject));
          const canCount = membership && denominator?.length && !route && !surface && !evidenceKind;
          return {
            summary: !scopeFiltered ? edition.techniques?.[id]?.observed : undefined,
            status: !scopeFiltered && edition.techniques?.[id]?.status,
            membership: canCount ? {
              count: denominator.filter((member) => membership.subjects.includes(member)).length,
              denominator: denominator.length,
              unit: coverage.unit,
            } : null,
            evidence,
            limited: Boolean(route || surface || evidenceKind),
          };
        }),
      };
    }) : [];

  const message = selected.length < 2 ? 'Choose two editions.' :
    earlier === later ? 'Choose two different editions to compare.' :
    !ordered ? 'Choose the editions in chronological order.' :
    !rule || rule.eligibility !== 'qualitative' ? rule?.note || 'This study has no reviewed comparison for those editions.' :
    fixed && common.size === 0 ? 'These editions have no common subjects for a fixed-cohort comparison.' :
    rule.note;
  return { active, selected, subjects, rows, records, message };
}

function setup(root) {
  const series = JSON.parse(root.dataset.model);
  const find = (name) => root.querySelector(`[data-${name}]`);
  const reading = find('reading');
  const names = ['earlier', 'later', 'mode', 'subject', 'technique', 'route', 'surface', 'evidence-kind'];
  const controls = Object.fromEntries(names.map((name) => [name, find(name)]));
  const cards = Array.from(root.querySelectorAll('[data-evidence-id]'));
  const body = find('comparison-rows');
  const heads = root.querySelectorAll('[data-edition-heading]');
  const routes = Array.from(root.querySelectorAll('[data-route-description]'));

  function filters() {
    const values = Object.fromEntries(names.map((key) => [key, controls[key].value]));
    return { ...values, evidenceKind: values['evidence-kind'] };
  }

  function fillTable(comparison) {
    if (!comparison.active) {
      body.replaceChildren();
      return;
    }
    const fragment = document.createDocumentFragment();
    for (const row of comparison.rows) {
      const tr = document.createElement('tr');
      tr.dataset.techniqueRow = row.id;
      const name = document.createElement('th');
      name.scope = 'row';
      name.textContent = `${row.name} · ${row.id}`;
      tr.append(name);
      for (const [index, cell] of row.cells.entries()) {
        const td = document.createElement('td');
        const label = document.createElement('span');
        label.className = 'evolution-cell-label';
        label.textContent = comparison.selected[index].title;
        label.setAttribute('aria-hidden', 'true');
        td.append(label);
        const content = document.createElement('p');
        if (cell.membership) {
          const { count, denominator, unit } = cell.membership;
          content.textContent = count ? `${count}/${denominator} ${unit}`
            : `No recorded membership among ${denominator} assessed subjects.`;
        } else {
          content.textContent = cell.summary || (cell.evidence.length ? 'Evidence or relevant case context in this selection.'
            : cell.limited ? 'No evidence matches these filters.' : 'Membership or procedure evidence is unassessed in this inventory.');
        }
        td.append(content);
        if (cell.status) {
          const status = document.createElement('p');
          status.textContent = cell.status;
          td.append(status);
        }
        if (cell.evidence.length) {
          const list = document.createElement('ul');
          for (const { record } of cell.evidence) {
            const item = document.createElement('li');
            const link = document.createElement('a');
            link.dataset.evidenceLink = record.id;
            link.href = `#${record.anchor}`;
            link.textContent = record.id;
            item.append(link);
            list.append(item);
          }
          td.append(list);
        }
        tr.append(td);
      }
      fragment.append(tr);
    }
    for (const [index, header] of heads.entries()) header.textContent = comparison.selected[index].title;
    body.replaceChildren(fragment);
  }

  function render() {
    const comparison = selectComparison(series, filters());
    find('comparison-message').textContent = comparison.message;
    find('comparison-matrix').hidden = !comparison.active;
    fillTable(comparison);
    const visible = new Map(comparison.records.map((item) => [item.record.anchor, item]));
    const matchingRoutes = new Set();
    for (const { edition, relations } of comparison.records) {
      for (const { relationship } of relations) matchingRoutes.add(`${edition}:${relationship.route}`);
    }
    for (const description of routes) description.hidden = !matchingRoutes.has(description.dataset.routeDescription);
    for (const card of cards) {
      const matching = visible.get(card.id);
      card.hidden = !matching;
      const relationIndices = new Set(matching?.relations.map(({ index }) => String(index)));
      const relationshipRows = card.querySelectorAll('[data-evidence-relationship]');
      const legacyContext = card.querySelector('[data-legacy-case-context]');
      if (legacyContext) legacyContext.hidden = relationIndices.size < relationshipRows.length;
      for (const row of relationshipRows) {
        row.hidden = !relationIndices.has(row.dataset.evidenceRelationship);
        for (const item of row.querySelectorAll('[data-evidence-surface]')) {
          item.hidden = Boolean((controls.surface.value && controls.surface.value !== item.dataset.evidenceSurface)
            || (controls['evidence-kind'].value && controls['evidence-kind'].value !== item.dataset.evidenceKind));
        }
      }
    }
    find('procedure-message').textContent = comparison.records.length
      ? `${comparison.records.length} evidence records match this selection.`
      : 'No evidence matches this selection. Unavailable evidence leaves the behavior unassessed.';
  }

  function syncSubjects(selected) {
    const { subjects } = selectComparison(series, filters());
    controls.subject.replaceChildren(new Option('All subjects', ''));
    for (const [id, name] of subjects) controls.subject.add(new Option(name, id));
    if (subjects.has(selected)) controls.subject.value = selected;
  }

  function persist() {
    const url = new URL(window.location.href);
    for (const [name, control] of Object.entries(controls)) {
      if (control.value) url.searchParams.set(name, control.value);
      else url.searchParams.delete(name);
    }
    history.replaceState(null, '', url);
  }

  function applyUrl() {
    const url = new URL(window.location.href);
    for (const [name, control] of Object.entries(controls)) {
      if (name === 'subject') continue;
      const value = url.searchParams.get(name);
      if (Array.from(control.options).some((option) => option.value === value)) control.value = value;
    }
    syncSubjects(url.searchParams.get('subject'));
    const hash = url.hash.slice(1);
    const linkedEdition = hash.startsWith('edition-') ? hash.slice(8) : series.manifest.current;
    if (series.manifest.sequence.includes(linkedEdition)) reading.value = linkedEdition;
    const route = routes.find((item) => item.id === hash);
    if (route && !url.searchParams.has('route')) controls.route.value = route.dataset.routeId;
    render();
    const record = cards.find((item) => item.id === hash);
    if (record && !record.hidden) record.open = true;
    if (record?.hidden) find('procedure-message').textContent =
      'The linked evidence lies outside the current selection. Change the filters to inspect it.';
  }

  reading.addEventListener('change', () => {
    const id = `edition-${reading.value}`;
    window.location.hash = id;
    document.getElementById(id)?.querySelector('h3')?.focus({ preventScroll: true });
  });
  for (const control of Object.values(controls)) control.addEventListener('change', () => {
    syncSubjects(controls.subject.value);
    render();
    persist();
  });
  window.addEventListener('hashchange', applyUrl);
  applyUrl();
  for (const controls of root.querySelectorAll('[data-interactive]')) controls.hidden = false;
}

if (typeof document !== 'undefined') {
  for (const root of document.querySelectorAll('[data-evolution]')) setup(root);
}
