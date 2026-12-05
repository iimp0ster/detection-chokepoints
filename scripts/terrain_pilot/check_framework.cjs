// Run against the built site. Report only public UI labels, styles and ratios.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { chromium } = require(process.argv[3] || "playwright-core");
const url = process.argv[4];
const output = process.env.FRAMEWORK_REPORT;
function inspect() {
  function color(css) {
    const values = css.match(/[\d.]+/g).map(Number);
    return [...values.slice(0, 3), values[3] ?? 1];
  }
  function blend(front, back) {
    return front.slice(0, 3).map((value, i) => value * front[3] + back[i] * (1 - front[3]));
  }
  function background(el) {
    if (!el) return [255, 255, 255];
    return blend(color(getComputedStyle(el).backgroundColor), background(el.parentElement));
  }
  function luminance(rgb) {
    return rgb.map(value => value / 255).map(v => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4)
      .reduce((sum, v, i) => sum + v * [.2126, .7152, .0722][i], 0);
  }
  function measure(el, kind, foreground, bg, minimum) {
    const fg = blend(color(foreground), bg);
    const l = [luminance(fg), luminance(bg)].sort((a,b) => b-a);
    const ratio = (l[0]+.05)/(l[1]+.05);
    return {element:el.tagName, label:el.textContent.trim().slice(0,48), kind, fg, bg, ratio, minimum};
  }
  const rows = [];
  for (const el of document.querySelectorAll(".fw-content *, .hero *")) {
    if (!el.getClientRects().length || ![...el.childNodes].some(n => n.nodeType === 3 && n.textContent.trim()) || el.closest('[aria-hidden=true],script,svg')) continue;
    const style = getComputedStyle(el);
    const large = parseFloat(style.fontSize) >= 24 || (+style.fontWeight >= 700 && parseFloat(style.fontSize) >= 18.667);
    rows.push(measure(el,"text",style.color,background(el),large ? 3 : 4.5));
    if (el.matches(".graph-btn,.btn-secondary")) rows.push(measure(el,"control boundary",style.borderTopColor,background(el.parentElement),3));
    if (el.matches(":focus-visible")) {
      if (style.outlineStyle === "none") throw Error("Missing focus outline");
      rows.push(measure(el,"focus",style.outlineColor,background(el.parentElement),3));
    }
  }
  return rows;
}
(async () => {
  const browser = await chromium.launch();
  const report = [];
  try {
    if(output) fs.mkdirSync(output,{recursive:true});
    for (const motion of ["reduce","no-preference"]) {
      for (const width of [320,390,840,1440]) {
        const page = await browser.newPage({viewport:{width,height:width < 500 ? 844 : 1000},reducedMotion:motion});
        await page.route("**/*", r => r.request().url().startsWith(url) ? r.continue() : r.abort());
        await page.goto(url + "/framework/");
        await page.evaluate(() => document.fonts.ready);
        for(const theme of ["light","dark"]) {
          await page.keyboard.press("Tab");
          await page.locator(".graph-btn").first().focus();
          // Measure the first painted frame. A computed-style read inside the mutation
          // itself can see sub-millisecond reduced-motion transitions before any paint.
          await page.evaluate(theme => new Promise(resolve => {
            document.documentElement.dataset.theme = theme;
            requestAnimationFrame(() => requestAnimationFrame(resolve));
          }), theme);
          const rows = await page.evaluate(inspect);
          assert(rows.some(row=>row.kind === "focus"));
          for (const row of rows) report.push({width,theme,motion,state:"switch",...row});
          if(output && motion === "reduce") {
            await page.evaluate(()=>window.scrollTo({top:0,behavior:"instant"}));
            await page.screenshot({path:path.join(output,"framework-"+width+"-"+theme+".png"),fullPage:true});
          }
          if (motion === "no-preference") {
            for (const control of await page.locator(".hero a, .fw-content a, .fw-content button").all()) {
              if (!await control.isVisible()) continue;
              await page.keyboard.press("Tab");
              await control.focus();
              const focused = (await page.evaluate(inspect)).filter(r=>r.kind === "focus");
              assert.equal(focused.length,1,"Keyboard focus indicator");
              for (const row of focused) report.push({width,theme,motion,state:"focus",...row});
              await control.hover();
              await page.waitForTimeout(200);
              const label = (await control.innerText()).trim();
              const hovered = (await page.evaluate(inspect)).filter(r=>r.label === label);
              assert(hovered.length > 0,"Hover target");
              for (const row of hovered) report.push({width,theme,motion,state:"hover",...row});
            }
          }
        }
        await page.close();
      }
    }
    if(output) fs.writeFileSync(path.join(output,"contrast.json"),JSON.stringify(report,null,2));
    const failed = report.filter(r=>r.ratio < r.minimum);
    if(failed.length) console.error(failed.slice(0,14).map(({width,theme,label,kind,ratio})=>({width,theme,label,kind,ratio})));
    assert.equal(failed.length,0,"Framework contrast failures");
    console.log(report.length+" computed WCAG contrast measurements across eight viewport/theme combinations");
  } finally {await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1});

