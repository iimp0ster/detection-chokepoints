const nav = document.querySelector("[data-study-nav]");
if (nav) {
  const menu = nav.querySelector("details");
  const wide = matchMedia("(min-width: 901px)");
  menu.open = wide.matches;
  wide.addEventListener("change", event => { menu.open = event.matches; });

  const targets = [...nav.querySelectorAll('a[href^="#"]')].map(link => ({
    link, section: document.getElementById(link.hash.slice(1))
  })).filter(item => item.section);

  let frame = 0;
  function track() {
    frame = 0;
    const active = targets.findLast(({section}) =>
      section.getBoundingClientRect().top <= parseFloat(getComputedStyle(section).scrollMarginTop) + 18
    ) || targets[0];
    for (const {link} of targets) {
      if (link === active?.link) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    }
  }
  function queue() {
    if (!frame) frame = requestAnimationFrame(track);
  }
  function revealAnchor() {
    const target = document.getElementById(location.hash.slice(1));
    let opened = false;
    for (let parent = target?.parentElement; parent; parent = parent.parentElement) {
      if (parent.tagName === "DETAILS" && !parent.open) {
        parent.open = true;
        opened = true;
      }
    }
    if (opened) target.scrollIntoView();
    queue();
  }
  addEventListener("scroll", queue, {passive:true});
  addEventListener("resize", queue);
  addEventListener("hashchange", revealAnchor);
  document.querySelector(".study-article")?.addEventListener("toggle", queue, true);
  revealAnchor();
}
