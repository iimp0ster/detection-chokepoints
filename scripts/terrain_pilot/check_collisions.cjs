const {chromium} = require(process.argv[3] || "playwright-core");
const {pathToFileURL} = require("node:url");
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
async function run(){
  const root = path.resolve(process.argv[2],"chokepoints");
  const browser = await chromium.launch();
  let count=0;
  try {
    for(const width of [320,390,840,1440]){
      const server=process.argv[4];
      const page=await browser.newPage({viewport:{width,height:900},offline:!server});
      if(server) await page.route("**/*", route=>route.request().url().startsWith(server) ? route.continue() : route.abort());
      for(const slug of fs.readdirSync(root)){
        await page.goto(server ? server+"/chokepoints/"+slug+"/" : pathToFileURL(path.join(root,slug,"index.html")).href);
        const ui=page.locator("[data-catalog-ready=true]");
        await ui.waitFor();
        await page.evaluate(()=>document.fonts.ready);
        const routes=ui.locator("[data-catalog-route]");
        const ids=await routes.locator("option").evaluateAll(options=>options.map(o=>o.value));
        for(const theme of ["light","dark"]){
          await page.locator("html").evaluate((el,value)=>el.dataset.theme=value,theme);
          for(const box of await ui.locator("[data-catalog-source]").all()) await box.setChecked(theme==="light");
          for(const id of ids){
            await routes.selectOption(id);
            for(const perspective of ["behavior","terrain","telemetry"]){
              await ui.locator("[data-catalog-perspective]").selectOption(perspective);
              await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
              const overlaps=await ui.evaluate(el=>{
                const items=[...el.querySelectorAll(".behavior-node,.behavior-connector-copy,.behavior-anchor-active")];
                const problems=[];
                for(const [i,a] of items.entries())for(const b of items.slice(i+1)){
                  const x=a.getBoundingClientRect(),y=b.getBoundingClientRect();
                  if(Math.min(x.right,y.right)>Math.max(x.left,y.left)+.1 &&
                     Math.min(x.bottom,y.bottom)>Math.max(x.top,y.top)+.1) problems.push([a.textContent||a.outerHTML.slice(0,80),b.textContent||b.outerHTML.slice(0,80)]);
                }
                return problems;
              });
              assert.deepEqual(overlaps,[],[slug,width,id||"all",perspective,JSON.stringify(overlaps)].join(" "));
              count++;
            }
          }
        }
      }
      await page.close();
    }
    console.log(count+" graph states passed pairwise label, entity and placement-marker collision checks");
  } finally {await browser.close();}
}
run().catch(e=>{console.error(e);process.exitCode=1});
