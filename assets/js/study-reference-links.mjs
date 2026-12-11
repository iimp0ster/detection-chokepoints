function reveal(hash, {focus = false} = {}) {
  const id = hash.slice(1);
  const target = document.getElementById(id);
  if (!target) return;
  for (let node = target; node; node = node.parentElement) {
    if (node instanceof HTMLDetailsElement) node.open = true;
  }
  if (!focus) return;
  const heading = target instanceof HTMLDetailsElement ? target.querySelector(":scope > summary") : target;
  if (!heading) return;
  if (!heading.matches("a,button,summary,[tabindex]")) heading.tabIndex = -1;
  heading.focus({preventScroll:true});
  target.scrollIntoView({block:"start"});
}

document.addEventListener("click", event => {
  const link = event.target.closest("a[data-study-reference]");
  if (!link || event.button !== 0 || event.metaKey || event.altKey || event.ctrlKey || event.shiftKey) return;
  const url = new URL(link.href);
  if (url.origin === location.origin && url.pathname === location.pathname) {
    // Keep the normal fragment navigation and its history entry.
    reveal(url.hash,{focus:true});
  }
});

window.addEventListener("hashchange", () => reveal(location.hash));
window.addEventListener("pageshow", () => reveal(location.hash));
reveal(location.hash,{focus:/^#(?:place-|playbook-)/.test(location.hash)});
