/* Run against a production build with Playwright and Chromium available. */
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { once } = require('node:events');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const root = path.resolve(process.argv[2] || '_site');
const reportOnly = process.argv.includes('--report');
const extended = process.argv.includes('--extended');
const screensAt = process.argv.indexOf('--screens');
const screenDir = screensAt < 0 ? null : path.resolve(process.argv[screensAt + 1]);
const prefix = '/detection-chokepoints/';
const types = {
  '.html': 'text/html', '.css': 'text/css', '.mjs': 'text/javascript', '.js': 'text/javascript',
  '.json': 'application/json', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.png': 'image/png'
};
const fontFiles = ['press-start-2p.woff2', 'vt323.woff2', 'jetbrains-mono-400.woff2', 'jetbrains-mono-700.woff2'];
const d3Url = 'https://cdn.jsdelivr.net/npm/d3@7.9.0/dist/d3.min.js';
const chartUrl = 'https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js';
const cachedAssets = new Map([
  ['https://cdn.tailwindcss.com/', process.env.TAILWIND_PREVIEW],
  [d3Url, process.env.PINNED_D3_FILE],
  [chartUrl, process.env.PINNED_CHART_FILE]
].filter(([, file]) => file).map(([url, file]) => [url, fs.readFileSync(file)]));
for (const [url, integrity] of [
  [d3Url, 'CjloA8y00+1SDAUkjs099PVfnY2KmDC2BZnws9kh8D/lX1s46w6EPhpXdqMfjK6i'],
  [chartUrl, 'bs/nf9FbdNouRbMiFcrcZfLXYPKiPaGVGplVbv7dLGECccEXDW+S3zjqSKR5ZEaD']
]) {
  const bytes = cachedAssets.get(url);
  if (bytes) assert.equal(crypto.createHash('sha384').update(bytes).digest('base64'), integrity, url);
}
const surfaces = [
  ['home', ''],
  ['framework', 'framework/'],
  ['catalog', 'chokepoints/trusted-binary-dll-sideloading/'],
  ['chains', 'attack-chains/ransomware/'],
  ['trends', 'trends/masq-infra/'],
  ['agentic', 'trends/agentic-offensive-frameworks/'],
  ['trend-index', 'trends/']
];
const extraRoutes = [
  'attack-chains/', 'attack-chains/aitm/', 'attack-chains/hypervisor-compromise/',
  'attack-chains/identity-domination/', 'attack-chains/infostealers/', 'trends/clickgrab/',
  'trends/edge-exploits/'
];
const representativeScreens = new Set([
  'home-1440-dark', 'home-390-light', 'framework-1440-light', 'framework-768-dark',
  'catalog-390-dark', 'catalog-390-light', 'chains-1440-dark', 'chains-768-light',
  'trends-768-dark', 'trends-390-light', 'agentic-768-light', 'trend-index-1440-light',
  'lens-1440-dark', 'lens-768-light', 'lens-390-dark', 'lens-390-light'
]);

const server = http.createServer((req, res) => {
  const route = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
  const file = path.resolve(root, route.slice(prefix.length) + (route.endsWith('/') ? 'index.html' : ''));
  if (!route.startsWith(prefix) || !file.startsWith(root + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream' });
  fs.createReadStream(file).pipe(res);
});

async function typography(page) {
  return page.evaluate(async () => {
    await document.fonts.ready;
    const specs = ['400 18px "Press Start 2P"', '400 18px VT323', '400 18px "JetBrains Mono"', '700 18px "JetBrains Mono"'];
    const loaded = await Promise.all(specs.map(spec => document.fonts.load(spec, 'Defense 123')));
    const style = selector => {
      const element = document.querySelector(selector);
      if (!element) return null;
      const cs = getComputedStyle(element);
      return { family: cs.fontFamily, size: parseFloat(cs.fontSize), color: cs.color, radius: cs.borderTopLeftRadius };
    };
    const rootStyle = getComputedStyle(document.documentElement);
    return {
      faces: loaded.map(group => group.some(face => face.status === 'loaded')),
      body: style('body'), title: style('main h1'), section: style('main h2'),
      code: style('main code'), terrain: style('.terrain-schematic'), graph: style('#graph-svg svg text'),
      data: style('.trend-index-bar span, .bar-fill span, .study-measurement-band dd, .mi-stat-val, .cg-stat-val'),
      chartFamily: window.Chart?.defaults?.font?.family || null,
      panel: style('#chokepoints-grid .chokepoint-card, .cp-section-card, .fw-section .step-card, .framework-placement article'),
      tokens: ['--bg','--bg-card','--accent','--accent-dark','--high','--radius','--radius-lg'].map(token => rootStyle.getPropertyValue(token).trim()),
      overflow: document.documentElement.scrollWidth > innerWidth
    };
  });
}

function assertTypography(reading, theme, label) {
  assert.ok(reading.faces.every(Boolean), label + ' actual local font faces');
  assert.ok(reading.title?.family.includes('Press Start 2P'), label + ' title font');
  assert.ok(reading.section?.family.includes('VT323'), label + ' section font');
  assert.ok(reading.body.family.includes('JetBrains Mono'), label + ' body font');
  assert.ok(reading.body.size >= 13 && reading.title.size >= 14, label + ' readable mobile scale');
  assert.equal(reading.title.color, theme === 'light' ? 'rgb(156, 75, 22)' : 'rgb(240, 136, 62)', label + ' title color');
  assert.equal(reading.section.color, theme === 'light' ? 'rgb(156, 75, 22)' : 'rgb(255, 210, 58)', label + ' section color');
  for (const field of ['code', 'terrain', 'data', 'graph']) {
    if (reading[field]) assert.ok(reading[field].family.includes('JetBrains Mono'), label + ' ' + field);
  }
  if (reading.panel) assert.equal(reading.panel.radius, '0px', label + ' panel radius');
  assert.deepEqual(reading.tokens, theme === 'light'
    ? ['#eef1f5','#ffffff','#f0883e','#9c4b16','#ffd23a','0','0']
    : ['#0b0d10','#10141a','#f0883e','#3a1c08','#ffd23a','0','0'], label + ' tokens');
  assert.equal(reading.overflow, false, label + ' document overflow');
}

async function checkCatalogSearch(page) {
  const search = page.locator('#search-input');
  await search.fill('C2 Service Relationship Correlation');
  await page.waitForFunction(() => document.querySelector('#results-count').textContent ===
    '0 of 17 chokepoints · 1 infrastructure research entry');
  const research = page.locator('[data-catalog-group="infrastructure-research"]');
  assert.ok(await research.getByRole('link', {name: 'View C2 Service Relationship Correlation'}).isVisible());
}

async function checkComposition(page, base, width) {
  await page.goto(base);
  const search = page.locator('#search-input');
  await search.waitFor();
  const searchBox = await search.boundingBox();
  assert.ok(searchBox.y + searchBox.height <= 900, 'catalog search is visible on entry');
  if (width <= 640) {
    const tactic = page.getByRole('button', { name: 'Command and Control', exact: true });
    await tactic.focus();
    assert.ok(await tactic.evaluate(element => {
      const bounds = element.getBoundingClientRect();
      return element === document.activeElement && bounds.height >= 44 &&
        bounds.x >= 0 && bounds.right <= innerWidth;
    }), 'mobile filter remains reachable by keyboard');
  }

  await page.goto(base + 'framework/');
  const evidence = page.locator('#evidence-availability');
  const summary = evidence.locator('summary');
  await summary.press('Enter');
  assert.equal(await evidence.evaluate(element => element.open), true);
  assert.ok(await evidence.getByText(/37 deliveries represented 33 originals/).isVisible());

  await page.goto(base + 'chokepoints/c2-service-relationship-correlation/');
  const labels = page.locator('#documented-variations .variant-chokepoint-map');
  assert.equal(await labels.count(), 2);
  for (const label of await labels.allTextContents()) {
    assert.ok(label.trim().startsWith('Relationship evidence:'), label);
  }
}

async function checkKeyboardMenu(page) {
  const trigger = page.getByRole('button', {name: 'Open menu'});
  await trigger.focus();
  await page.keyboard.press('Enter');
  const menu = page.getByRole('dialog', {name: 'Site menu'});
  await menu.waitFor({state: 'visible'});
  await page.waitForFunction(() => document.activeElement.id === 'mobile-menu-close');
  await page.keyboard.press('Shift+Tab');
  assert.ok(await page.evaluate(() => document.activeElement.closest('#mobile-menu')));
  await menu.getByRole('button', {name: 'Trends'}).press('Enter');
  assert.ok(await menu.getByRole('link', {name: 'Trends overview'}).isVisible());
  await page.keyboard.press('Escape');
  assert.ok(await trigger.evaluate(element => element === document.activeElement));
}

async function checkFrameworkGraph(page, base) {
  await page.goto(base + 'framework/');
  const graph = page.locator('#graph-svg');
  const nodes = graph.locator('g[role="link"]');
  await nodes.first().waitFor({state: 'attached'});
  assert.equal(await nodes.count(), 18);
  assert.equal(await graph.getByRole('link', {name: /C2 Service Relationship/}).count(), 0);
  assert.equal(await graph.getByRole('link', {name: /Container Escape/}).count(), 1);
  await page.getByRole('button', {name: 'Command and Control', exact: true}).press('Enter');
  assert.deepEqual(await graph.locator('g[role="link"]:visible').evaluateAll(
    elements => elements.map(element => element.getAttribute('aria-label'))
  ), ['Linux Shared-Writable Staging to Execution (Land and Run)', 'Renamed RMM Tools']);
  await graph.getByRole('link', {name: 'Renamed RMM Tools', exact: true}).press('Enter');
  await page.waitForURL('**/chokepoints/renamed-rmm-tools/');
}

async function checkStaticReferences(browser, base) {
  const context = await browser.newContext({javaScriptEnabled: false, viewport: {width: 390, height: 900}});
  const page = await context.newPage();
  try {
    await context.route('**/*', route => route.request().url().startsWith(base) ? route.continue() : route.abort());
    await page.goto(base);
    assert.equal(await page.locator('#results-count').textContent(),
      '17 chokepoints · 1 behavioral research profile · 1 infrastructure research entry');
    assert.ok(await page.locator('[data-catalog-group="infrastructure-research"] a').first().isVisible());
    await page.goto(base + 'framework/');
    await page.getByText('Catalog relationships in text', {exact: true}).press('Enter');
    assert.equal(await page.locator('.framework-graph-reference > ul:first-of-type a').count(), 18);
    assert.ok(await page.locator('#framework-infrastructure-research a[href*="c2-service-relationship-correlation"]').isVisible());
    assert.equal(await page.locator('#graph-container').isVisible(), false);
    await page.goto(base + 'chokepoints/trusted-binary-dll-sideloading/');
    assert.ok(await page.locator('[data-assumption-id]').count() > 0);
    await page.goto(base + 'attack-chains/ransomware/');
    await page.getByText('Text routes and evidence links', {exact: true}).press('Enter');
    assert.ok(await page.getByText('Outcome evidence or gap', {exact: true}).first().isVisible());
    await page.goto(base + 'trends/masq-infra/');
    assert.ok(await page.locator('[data-trend-static]').count() > 0);
  } finally {
    await context.close();
  }
}

async function check() {
  for (const font of fontFiles) assert.equal(fs.readFileSync(path.join(root, 'assets/fonts', font)).toString('ascii', 0, 4), 'wOF2', font);
  if (screenDir) fs.mkdirSync(screenDir, { recursive: true });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port + prefix;
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined });
  const rows = [];
  const catalog = fs.readdirSync(path.join(root, 'chokepoints'), {withFileTypes: true})
    .filter(file => file.isDirectory()).map(file => 'chokepoints/' + file.name + '/');
  try {
    for (const width of extended ? [1440, 1024, 768, 390, 320] : [1440, 768, 390]) {
      for (const theme of ['dark', 'light']) {
        const context = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: theme, reducedMotion: 'reduce' });
        await context.addInitScript(theme => localStorage.setItem('dc-theme', theme), theme);
        await context.route('**/*', request => {
          const url = request.request().url();
          if (url.startsWith(base)) return request.continue();
          const bytes = cachedAssets.get(url);
          return bytes ? request.fulfill({ body: bytes, contentType: 'text/javascript', headers: { 'access-control-allow-origin': '*' } }) : request.abort();
        });
        const page = await context.newPage();
        const routes = width === 1440 && theme === 'dark'
          ? [...surfaces, ...[...extraRoutes, ...catalog].filter(route => !surfaces.some(([, existing]) => existing === route)).map(route => [route, route])]
          : surfaces;
        for (const [name, route] of routes) {
          assert.equal((await page.goto(base + route, {waitUntil: 'load'})).status(), 200, route);
          const reading = await typography(page);
          const label = name + '-' + width + '-' + theme;
          if (!reportOnly) assertTypography(reading, theme, label);
          if (!reportOnly && route === 'framework/' && cachedAssets.has(d3Url)) {
            assert.ok(reading.graph?.family.includes('JetBrains Mono'), label + ' rendered D3 graph');
          }
          if (!reportOnly && route === 'trends/edge-exploits/' && cachedAssets.has(chartUrl)) {
            assert.ok(reading.chartFamily?.includes('JetBrains Mono'), label + ' canvas chart font');
          }
          if (extended && !reportOnly && route === 'trends/masq-infra/') {
            const chart = page.locator('#mi-chart-lures svg');
            await chart.waitFor();
            const chartKey = await chart.evaluate(svg => {
              const week = [...svg.querySelectorAll('text')].filter(node => /^\d{4}-\d{2}$/.test(node.textContent));
              const legend = [...svg.querySelectorAll('.mi-series-legend text')];
              return {
                weeks: week.length, classes: legend.length,
                weekBottom: Math.max(...week.map(node => node.getBoundingClientRect().bottom)),
                legendTop: Math.min(...legend.map(node => node.getBoundingClientRect().top))
              };
            });
            assert.equal(chartKey.weeks, 4, label + ' distinct week labels');
            assert.equal(chartKey.classes, 6, label + ' distinct lure-class labels');
            assert.ok(chartKey.legendTop > chartKey.weekBottom, label + ' chart legend clears week labels');
          }
          if (screenDir && representativeScreens.has(label)) await page.screenshot({path:path.join(screenDir,label+'.png'), animations:'disabled'});
          if (name === 'catalog') {
            const lens = page.locator('#interactive-chokepoint-exercise');
            const graph = lens.locator('.behavior-graph, .terrain-schematic').first();
            await lens.evaluate(element => element.scrollIntoView({ block: 'start' }));
            if (await graph.count() && !reportOnly) {
              assert.ok((await graph.evaluate(element => getComputedStyle(element).fontFamily)).includes('JetBrains Mono'), label + ' Lens graph');
            }
            const lensLabel = 'lens-' + width + '-' + theme;
            if (screenDir && representativeScreens.has(lensLabel)) await page.screenshot({path:path.join(screenDir,lensLabel+'.png'), animations:'disabled'});
            if (width <= 900 && !reportOnly) {
              const link = page.getByRole('navigation', {name:'On this page'}).getByRole('link').last();
              await link.focus();
              const focus = await link.evaluate(element => {
                const box = element.getBoundingClientRect();
                return element === document.activeElement && box.height >= 44 && box.left >= 0 && box.right <= innerWidth;
              });
              assert.ok(focus, label + ' catalog keyboard rail');
            }
          }
          rows.push({ route, width, theme, ...reading });
        }
        if (!reportOnly) {
          await page.goto(base);
          await page.keyboard.press('Tab');
          assert.equal(await page.evaluate(() => document.activeElement.textContent.trim()), 'Skip to content');
          await page.keyboard.press('Enter');
          assert.equal(await page.evaluate(() => document.activeElement.id), 'main-content');
          await checkCatalogSearch(page);
          if (width <= 900) await checkKeyboardMenu(page);
          if (cachedAssets.has(d3Url)) await checkFrameworkGraph(page, base);
          if (extended) await checkComposition(page, base, width);
        }
        await context.close();
      }
    }
    if (!reportOnly) await checkStaticReferences(browser, base);
    console.log(JSON.stringify(rows, null, 2));
  } finally {
    await browser.close();
  }
}

check().catch(error => {
  console.error(error);
  process.exitCode = 1;
}).finally(() => server.close());
