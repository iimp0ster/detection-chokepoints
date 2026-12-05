const { chromium, firefox, webkit } = require(process.argv[3] || "playwright-core");
const fs = require("node:fs");
const path = require("node:path");
const {pathToFileURL} = require("node:url");
const assert = require("node:assert/strict");
const root = path.resolve(process.argv[2], "chokepoints");
const screenshots = path.resolve(process.argv[2], "../screenshots");
fs.mkdirSync(screenshots, {recursive:true});
async function visit(page, slug, name) {
  const file = path.join(root, slug, "index.html");
  if(name === "webkit"){
    await page.route("https://**/*", route => route.abort());
    const url = "http://localhost/" + slug + "/index.html";
    await page.route(url, route => route.fulfill({contentType:"text/html",body:fs.readFileSync(file)}), {times:1});
    await page.goto(url);
  } else await page.goto(pathToFileURL(file).href);
}
async function checkEngine(name, engine) {
  const browser = await engine.launch();
  try {
    for (const [size,viewport] of Object.entries({desktop:{width:1440,height:1000},mobile:{width:390,height:844}})) {
      const page = await browser.newPage({viewport,colorScheme:"dark",offline:name !== "webkit"});
      page.setDefaultTimeout(5000);
      const errors = [];
      page.on("pageerror", e=>errors.push(e.message));
      for (const slug of fs.readdirSync(root)) {
        await visit(page,slug,name);
        const ui = page.locator("[data-catalog-ready=true]");
        await ui.waitFor();
        const model = await ui.evaluate(el => JSON.parse(el.dataset.model));
        const lanes = page.locator(".terrain-map [data-route]");
        assert.equal(await lanes.count(),model.routes.length);
        if(name === "chromium"){
          await page.evaluate(()=>document.fonts.ready);
          await page.screenshot({path:path.join(screenshots,slug+"-"+size+"-opening.png")});
          await page.screenshot({path:path.join(screenshots,slug+"-"+size+"-full.png"),fullPage:true});
        }
        const themeButton = page.locator("[data-pilot-theme]");
        const map = page.locator("[data-terrain-map]");
        const mapLinks = map.locator("a[data-terrain-rel]");
        assert.deepEqual(new Set(await mapLinks.evaluateAll(links=>links.map(a=>a.dataset.terrainRel))),new Set(Object.keys(model.relationships)));
        for (const theme of ["light","dark"]) {
          await themeButton.click();
          assert.equal(await page.locator("html").getAttribute("data-theme"),theme);
          assert.equal(await ui.locator("[data-catalog-source]:checked").count(),0);
          const operation = map.locator(size === "desktop" ? "svg a" : ".terrain-lane a").first();
          await operation.focus();
          await operation.press("Enter");
          const boundary = await operation.getAttribute("data-terrain-rel");
          assert.equal(await ui.locator("[data-catalog-inspector] [data-placement-id]").getAttribute("data-placement-id"),
                       model.relationships[boundary].placement.id);
          assert.equal(await ui.locator("[data-catalog-mode=strategy]").getAttribute("aria-pressed"),"true");
          assert(await ui.locator("[data-inspector-heading]").evaluate(el=>el===document.activeElement));
          assert.equal(await ui.locator("[data-catalog-source]:checked").count(),0);
          if (name === "chromium" && theme==="light") {
            await map.evaluate(el=>el.scrollIntoView({block:"start",behavior:"instant"}));
            await page.screenshot({path:path.join(screenshots,slug+"-"+size+"-light-map.png")});
          }
        }
        await ui.locator("[data-catalog-route]").selectOption("");
        const selector = ui.locator("[data-catalog-perspective]");
        const rel = ui.locator("[data-lens-relationship]");
        await rel.locator("option").nth(1).waitFor({state:"attached"});
        const ids = await rel.locator("option").evaluateAll(options=>options.map(o=>o.value).filter(Boolean));
        assert.deepEqual(new Set(ids), new Set(Object.keys(model.relationships)));
        await selector.selectOption("terrain");
        const routeSelect = ui.locator("[data-catalog-route]");
        for (const route of model.routes) {
          await routeSelect.selectOption(route.id);
          const projected = await rel.locator("option").evaluateAll(o=>o.map(x=>x.value).filter(Boolean));
          assert.deepEqual(projected.sort(), [...route.required,...route.optional].sort());
          assert.equal(await ui.locator("[data-route-traversal] .terrain-handoff").count(),route.handoffs.length);
          const steps = await page.locator('.terrain-lane[data-route="'+route.id+'"] [data-step]').evaluateAll(items=>items.map(el=>el.dataset.step));
          assert.deepEqual(steps,route.required);
          for (const step of model.terrainRoutes.find(r=>r.id===route.id).steps) {
            const stop = page.locator('.terrain-lane[data-route="'+route.id+'"] [data-step="'+step.id+'"]');
            assert((await stop.innerText()).includes(model.operations[step.operation].constraint));
            if (step.handoff) {
              for (const text of [model.entities[step.handoff.actor].label,model.entities[step.handoff.resource].label,step.handoff.reason]) {
                assert((await stop.innerText()).includes(text));
                assert((await ui.locator("[data-route-traversal]").innerText()).includes(text));
              }
            }
          }
        }
        await routeSelect.selectOption(model.routes[0].id);
        await ui.locator("[data-catalog-mode=learn]").click();
        for (const [i,lesson] of model.lessons.entries()) {
          assert.equal(await ui.locator("[data-catalog-prompt]").textContent(),lesson.question);
          assert.equal(await ui.locator("[data-catalog-inspector] [data-placement-id]").getAttribute("data-placement-id"),model.relationships[lesson.relationship].placement.id);
          const radios = ui.locator("[data-catalog-judgment] input");
          for (const [j,answer] of lesson.answers.entries()){
            await radios.nth(j).check();
            assert.equal(await ui.locator("[data-catalog-judgment] [role=status]").textContent(),answer.feedback);
          }
          if(i===1 && name==="chromium"){
            await ui.locator("[data-catalog-guide]").evaluate(el=>el.scrollIntoView({block:"start",behavior:"instant"}));
            await page.screenshot({path:path.join(screenshots,slug+"-"+size+"-learn.png")});
          }
          if(i < model.lessons.length-1) await ui.locator("[data-catalog-next]").click();
        }
        await routeSelect.selectOption("");
        await ui.locator("[data-catalog-mode=strategy]").click();
        if (slug === "trusted-binary-dll-sideloading") {
          await rel.selectOption("module-map");
          const panel = ui.locator("[data-catalog-inspector]");
          await ui.locator("input[value=edr-module]").check();
          assert((await panel.textContent()).includes("Alternative observation selected"));
          assert(!(await panel.textContent()).includes("Matching event family selected"));
          await ui.locator("input[value=sysmon-image]").check();
          assert((await panel.textContent()).includes("Matching event family selected"));
          await ui.locator("input[value=forwarded-image]").check();
          assert((await panel.textContent()).includes("same Sysmon record"));
          for(const box of await ui.locator("[data-catalog-source]").all()) await box.uncheck();
        }
        for(const id of ids) {
          await rel.selectOption(id);
          const panel = ui.locator("[data-catalog-inspector] [data-placement-id]");
          const placement = await panel.getAttribute("data-placement-id");
          const staticRow = page.locator("#detection-strategy [id='"+placement+"']");
          assert.equal(await staticRow.count(), 1);
          assert.equal(await panel.locator("[data-validation-status]").getAttribute("data-validation-status"),
                       await staticRow.locator("[data-validation-status]").getAttribute("data-validation-status"));
          const artifactIds = container=>container.locator("[data-artifact-id]").evaluateAll(a=>a.map(x=>x.dataset.artifactId));
          assert.deepEqual(await artifactIds(panel), await artifactIds(staticRow));
        }
        const selected = await rel.inputValue();
        await ui.locator("[data-catalog-source]").first().check();
        await selector.selectOption("telemetry");
        assert.equal(await rel.inputValue(), selected);
        await ui.locator("[data-inspector-jump]").click();
        assert.equal(await page.evaluate(()=>document.activeElement.matches("[data-inspector-heading]")),true);
        const width = await page.evaluate(()=>[document.documentElement.scrollWidth,innerWidth]);
        assert(width[0] <= width[1]+1,slug+" overflow "+width);
        await ui.locator("[data-catalog-mode=explore]").click();
        await selector.selectOption("terrain");
        const focus = await ui.evaluate(el=>JSON.parse(el.dataset.model).focus);
        await rel.selectOption(focus);
        if(name === "chromium"){
          await ui.locator("h2").scrollIntoViewIfNeeded();
          await page.evaluate(size => {
            const target = size === "mobile" ? "[data-lens-viewport]" : "[data-catalog-lens]";
            document.querySelector(target).scrollIntoView({block:"start",behavior:"instant"});
          },size);
          await page.screenshot({path:path.join(screenshots,slug+"-"+size+".png")});
        }
        assert.deepEqual(errors, []);
      }
      await page.close();
      console.log(name, size, fs.readdirSync(root).length+" entries passed");
    }
    for (const width of [320,390,840,1440]) {
      for (const colorScheme of ["dark","light"]) {
        const narrow = await browser.newPage({viewport:{width,height:900},colorScheme,javaScriptEnabled:false,offline:name !== "webkit"});
        for (const slug of fs.readdirSync(root)) {
          await visit(narrow,slug,name);
          const diagram = narrow.locator(".terrain-schematic");
          const labels = (await diagram.getAttribute("aria-labelledby")).split(" ");
          for (const id of labels) assert.equal(await narrow.locator("#"+id).count(),1);
          assert.equal(await narrow.locator(".terrain-map-viewport").evaluate(el=>getComputedStyle(el).backgroundColor),
                       colorScheme === "dark" ? "rgb(16, 24, 32)" : "rgb(255, 255, 255)");
          const fits = await diagram.locator(".terrain-node").evaluateAll(nodes => nodes.every(node => {
            const box = node.querySelector("rect").getBBox();
            return [...node.querySelectorAll("text")].every(text => {
              const label = text.getBBox();
              return label.x >= box.x-1 && label.x+label.width <= box.x+box.width+1 &&
                     label.y >= box.y-1 && label.y+label.height <= box.y+box.height+1;
            });
          }));
          assert(fits,slug+" diagram labels at "+width);
          const checkWidth = () => narrow.evaluate(()=>document.documentElement.scrollWidth <= innerWidth+1);
          assert(await checkWidth(),slug+" overflow at "+width);
          if(width<=390) {
            await narrow.locator(".terrain-zoom input").check();
            assert(await diagram.evaluate(el=>el.clientWidth>=620));
            assert(await checkWidth(),slug+" zoom overflow");
          }
        }
        await narrow.close();
      }
    }
    console.log(name,"320/390/840/1440 px · both system themes and static diagram controls passed");
    const page = await browser.newPage({javaScriptEnabled:false, offline:name !== "webkit"});
    for(const slug of fs.readdirSync(root)){
      await visit(page,slug,name);
      assert.equal(await page.locator("h2").count(),8);
      assert(await page.locator(".terrain-map").isVisible());
      const op = page.locator(".terrain-lane a[data-terrain-rel]").first();
      const fallback = await op.getAttribute("href");
      await op.click();
      assert(await page.locator(fallback).isVisible());
      const lessons = page.locator("[data-catalog-fallback] > details").first();
      await lessons.locator("summary").first().click();
      assert(await lessons.locator("details").first().isVisible());
      assert(await page.locator("[data-catalog-fallback] details").first().isVisible());
      assert(await page.locator("#detection-strategy details[open]").isVisible());
    }
    console.log(name,"no JavaScript "+fs.readdirSync(root).length+" entries passed");
  } finally {await browser.close();}
}
(async()=>{for(const [name, engine] of Object.entries({chromium,firefox,webkit}).filter(([n])=>!process.env.PILOT_ENGINE || n===process.env.PILOT_ENGINE)) await checkEngine(name, engine);})().catch(e=>{console.error(e);process.exitCode=1});
