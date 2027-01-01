import {element} from "./behavior-graph.mjs";

const lanes = [["behavior", "Behavior"], ["production", "Telemetry production"],
  ["collection", "Collection"], ["availability", "Evidence availability"]];

export function mountCatalogReplay(root, onFrame) {
  const panel = root.querySelector("[data-catalog-replay]");
  if (!panel) return null;
  const opener = root.querySelector("[data-replay-open]");
  const availability = root.querySelector("[data-replay-availability]");
  const inspector = root.querySelector("[data-replay-inspector]");
  const ordinary = root.querySelector("[data-catalog-inspector]");
  const control = name => panel.querySelector("[data-replay-" + name + "]");
  const transport = control("transport");
  const slider = control("seek");
  const play = control("play");
  const speed = control("speed");
  const description = control("description");
  const status = control("status");
  let plan, index = 0, timer, selectedSources = [];
  let playing = false;
  let activeFrame = null;
  const evidence = element("details", "replay-full-evidence");
  const evidenceBody = element("div");
  evidence.append(element("summary", "", "Full evidence lanes and sources"), evidenceBody);
  inspector.append(evidence);

  function stop() {
    clearTimeout(timer);
    playing = false;
  }

  function paint() {
    const frame = !panel.hidden ? plan?.frames[index] : null;
    const changed = frame !== activeFrame;
    activeFrame = frame;
    inspector.hidden = !frame;
    ordinary.hidden = Boolean(frame);
    transport.hidden = !plan;
    description.textContent = plan?.title || "";
    play.textContent = playing ? "Pause" : "Play";
    if (frame) {
      slider.max = String(plan.frames.length - 1);
      slider.value = String(index);
      slider.setAttribute("aria-valuetext", frame.title + ", step " + (index + 1) + " of " + plan.frames.length);
      control("previous").setAttribute("aria-disabled", String(index === 0));
      control("next").setAttribute("aria-disabled", String(index === plan.frames.length - 1));
      const statusText = (index + 1) + " / " + plan.frames.length + " · " + frame.title;
      if (status.textContent !== statusText) status.textContent = statusText;
      const finding = control("finding");
      finding.textContent = frame.brief ?? frame[frame.stage] ?? frame.title;
      finding.toggleAttribute("data-replay-stage", changed);
      control("limit").querySelector("span").textContent = frame.caution ?? frame.limit;
      const list = element("dl", "replay-lanes");
      for (const [key, label] of lanes) {
        const term = element("dt", "", label);
        const value = key === "availability" && frame.sources
          ? visibility(frame, selectedSources) : frame[key];
        const detail = element("dd", "", value || "Unspecified at this step.");
        if (frame.stage === key) {
          term.dataset.replayStage = "";
          if (changed) detail.dataset.replayStage = "";
        }
        list.append(term, detail);
      }
      inspector.dataset.replayType = plan.type;
      const title = element("h4", "", frame.title);
      const basis = element("p", "replay-description", plan.note);
      const limit = element("p", "replay-limit", "Conclusion limit. " + frame.limit);
      evidenceBody.replaceChildren(title, basis, list, limit);
      if (frame.caseId) {
        const link = element("a", "replay-reference", "Read the case and sources");
        link.href = "#applied-case-" + frame.caseId;
        link.addEventListener("click", () => {
          const target = root.querySelector(link.hash);
          if (target) target.open = true;
          const container = target?.parentElement.closest("details");
          if (container) container.open = true;
        });
        evidenceBody.append(link);
      }
      if (frame.evidence?.length) {
        const rows = element("ul", "replay-evidence");
        for (const item of frame.evidence) rows.append(element("li", "", item.text));
        evidenceBody.append(rows);
      }
    }
    onFrame(frame, changed);
  }

  function schedule() {
    clearTimeout(timer);
    if (!playing || !plan || panel.hidden) return;
    timer = setTimeout(() => {
      index++;
      if (index >= plan.frames.length - 1) stop();
      paint();
      schedule();
    }, 2200 / Number(speed.value));
  }

  function seek(next) {
    if (!plan) return;
    stop();
    index = Math.max(0, Math.min(next, plan.frames.length - 1));
    paint();
  }

  play.addEventListener("click", () => {
    if (!plan || plan.frames.length < 2) return;
    if (playing) stop();
    else {
      if (index === plan.frames.length - 1) index = 0;
      playing = true;
    }
    paint();
    schedule();
  });
  control("restart").addEventListener("click", () => seek(0));
  control("previous").addEventListener("click", () => seek(index - 1));
  control("next").addEventListener("click", () => seek(index + 1));
  speed.addEventListener("change", schedule);
  slider.addEventListener("input", () => seek(Number(slider.value)));
  function close(returnFocus = false) {
    if (panel.hidden) return;
    panel.hidden = true;
    opener.setAttribute("aria-expanded", "false");
    stop();
    paint();
    if (returnFocus) opener.focus();
  }

  opener.addEventListener("click", () => {
    if (!plan) return;
    if (!panel.hidden) return close(true);
    panel.hidden = false;
    opener.setAttribute("aria-expanded", "true");
    paint();
    control("close").focus({preventScroll:true});
    panel.scrollIntoView({block:"start", inline:"nearest", behavior:"instant"});
  });
  control("close").addEventListener("click", () => close(true));
  document.addEventListener("visibilitychange", () => {
    if (document.hidden && playing) { stop(); paint(); }
  });
  return {
    sync(next, sources = [], unavailable = "") {
      opener.hidden = !next;
      availability.hidden = Boolean(next);
      availability.textContent = next ? "" : unavailable;
      if (!next) close();
      if (next?.id !== plan?.id) {
        stop();
        index = 0;
        evidence.open = false;
      }
      // Keep immutable frame identity when only availability or perspective changes.
      if (next?.id !== plan?.id) plan = next;
      selectedSources = sources;
      play.disabled = !plan || plan.frames.length < 2;
      slider.disabled = !plan || plan.frames.length < 2;
      paint();
    },
    close,
    get frame() { return activeFrame; },
    markRows(frame) {
      const rows = new Set(frame?.evidence?.filter(item => item.highlight !== false).map(item => item.row));
      if (frame?.observation) rows.add(frame.observation);
      for (const row of root.querySelectorAll("[data-native-row]")) {
        row.toggleAttribute("data-replay-current", rows.has(row.dataset.nativeRow));
      }
      for (const track of root.querySelectorAll("[data-native-track]")) {
        track.toggleAttribute("data-replay-current", Boolean(track.querySelector("[data-replay-current]")));
      }
    }
  };
}

function visibility(frame, sources) {
  const available = sources.filter(source => frame.sources.includes(source.id));
  return available.length
    ? available.map(source => source.label).join(", ") + " selected for potential visibility. No record is supplied by selection."
    : "No mapped source selected. The modeled operation remains the same.";
}
