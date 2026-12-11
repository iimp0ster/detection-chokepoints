import {el} from "./view.mjs";
import {createWindowsScene} from "./windows-illustration.mjs";
import {createIdentityScene} from "./identity-illustration.mjs";

export function createTerrainIllustration(study, signal) {
  const {title,description,art,steps} = study === "aitm" ? createIdentityScene() : createWindowsScene();
  const disclosure = el("details",undefined,"ill-disclosure terrain-illustration");
  const figure = el("figure",undefined,"ill-figure");
  const caption = el("figcaption",undefined,"ill-caption");
  const provenance = el("span","Conceptual walkthrough · Reading order","ill-provenance");
  const stepTitle = el("strong");
  const stepDetail = el("p");
  const stepText = el("div",undefined,"ill-step");
  stepText.setAttribute("aria-live","polite");
  stepText.append(stepTitle,stepDetail);
  caption.append(provenance,el("strong",title),el("p",description));
  art.classList.add("ill-art");

  const controls = el("div",undefined,"ill-controls");
  controls.setAttribute("role","group");
  controls.setAttribute("aria-label","Conceptual walkthrough controls");
  const previous = el("button","Previous");
  const play = el("button","Play");
  const next = el("button","Next");
  const position = el("span",undefined,"ill-position");
  for (const button of [previous,play,next]) button.type = "button";
  controls.append(previous,play,next,position);

  let current = 0;
  let playing = false;
  let timer;
  let transitions = [];
  const layers = [...art.querySelectorAll("[data-layer]")];
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  function cancelMotion() {
    for (const animation of transitions) animation.cancel();
    transitions = [];
  }
  function pause() {
    clearTimeout(timer);
    playing = false;
    play.textContent = "Play";
    cancelMotion();
  }
  function paint(animate = false) {
    cancelMotion();
    const step = steps[current];
    const state = current + 1;
    figure.dataset.chapter = step.key;
    position.textContent = state + " / " + steps.length;
    stepTitle.textContent = step.title;
    stepDetail.textContent = step.description;
    previous.disabled = current === 0;
    next.disabled = current === steps.length - 1;
    for (const layer of layers) {
      const selected = layer.dataset.layer === step.key;
      layer.toggleAttribute("data-emphasis",selected);
      if (!selected || !animate || reduced.matches || !disclosure.open) continue;
      const targets = layer.matches(".ill-object,.ill-wire") ? [layer] : layer.querySelectorAll(".ill-object,.ill-wire");
      transitions.push(...[...targets].map(target =>
        target.animate([{opacity:.45},{opacity:1}],{duration:410,easing:"cubic-bezier(.2,.7,.3,1)"})));
    }
  }
  function advance(amount) {
    current = Math.min(steps.length-1,Math.max(0,current+amount));
    paint(true);
  }
  function schedule() {
    timer = setTimeout(() => {
      advance(1);
      if (current < steps.length - 1) schedule();
      else {
        playing = false;
        play.textContent = "Play";
      }
    },2300);
  }
  previous.onclick = () => { pause(); advance(-1); };
  next.onclick = () => { pause(); advance(1); };
  play.onclick = () => {
    if (playing) return pause();
    if (current === steps.length - 1) {
      current = 0;
      paint(true);
    }
    playing = true;
    play.textContent = "Pause";
    schedule();
  };
  disclosure.addEventListener("toggle",() => { if (!disclosure.open) pause(); });
  document.addEventListener("visibilitychange",() => { if (document.hidden) pause(); },{signal});
  signal?.addEventListener("abort",pause,{once:true});
  reduced.addEventListener("change",cancelMotion,{signal});
  figure.append(caption,art,controls,stepText);
  disclosure.append(el("summary","Conceptual Digital Terrain"),figure);
  paint();
  return {disclosure,pause};
}
