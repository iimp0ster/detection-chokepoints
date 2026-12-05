const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {chromium} = require(process.argv[3] || "playwright-core");
(async()=>{
  const browser = await chromium.launch();
  const url = process.argv[4];
  const slugs = fs.readdirSync(path.join(__dirname,"entries")).map(f=>path.basename(f,".json"));
  let copies = 0, examples = 0;
  try {
    const context = await browser.newContext({permissions:["clipboard-read","clipboard-write"]});
    const page = await context.newPage();
    const staticPage = await browser.newPage({javaScriptEnabled:false,viewport:{width:390,height:844}});
    for (const tab of [page,staticPage]) await tab.route("**/*",r=>r.request().url().startsWith(url)?r.continue():r.abort());
    for (const slug of slugs) {
      const href = url+"/chokepoints/"+slug+"/";
      await staticPage.goto(href);
      if (slug === "container-escape-variations") {
        assert(await staticPage.locator("#raw-logs pre").count());
        continue;
      }
      for (const row of await staticPage.locator("#catalog-resources details[data-record]").all()) {
        const summary = row.locator("summary").first();
        await summary.evaluate(el=>el.scrollIntoView({block:"center",behavior:"instant"}));
        await summary.click();
        const body = await row.innerText();
        assert(body.trim().length > (await row.locator("summary").first().innerText()).trim().length);
        examples += await row.locator(".cp-tp-body").count();
        assert.equal(await row.locator("[data-copy-rule]:visible").count(),0);
      }
      assert.equal(await staticPage.locator("[data-placement-id] [data-record], [data-record] [data-placement-id]").count(),0);
      await page.goto(href);
      for (const block of await page.locator("[data-rule-path]").all()) {
        await block.evaluate(el=>el.closest("details").open=true);
        const download = block.locator("a[download]");
        const pending = page.waitForEvent("download");
        await download.click();
        const file = await pending;
        const stream = await file.createReadStream(), chunks=[];
        for await (const chunk of stream) chunks.push(chunk);
        const source = Buffer.concat(chunks);
        await block.locator("[data-copy-rule]").click();
        const copied = await page.evaluate(()=>navigator.clipboard.readText());
        // Windows clipboards can translate LF to CRLF. DOM must preserve the source exactly.
        assert.equal(copied.replace(/\r\n/g,"\n"),source.toString("utf8").replace(/\r\n/g,"\n"));
        assert(Buffer.from(await block.locator("code").textContent()).equals(source));
        copies++;
      }
    }
    console.log(slugs.length+" static pages, "+examples+" expandable stage examples, "+copies+" browser copy/download pairs passed.");
  } finally {await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});

