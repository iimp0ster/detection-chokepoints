import {element} from "./behavior-graph.mjs";

export function inspectorSection(title, ...content) {
  const section = element("section", "lens-inspector-section");
  section.append(element("h5", "", title), ...content);
  return section;
}

export function lensDisclosure(key, label, ...content) {
  const details = element("details", "lens-disclosure");
  details.dataset.lensDetail = key;
  details.append(element("summary", "", label), ...content);
  return details;
}

export function replaceLensInspector(container, selection, ...content) {
  const open = container.dataset.interaction === selection
    ? new Set([...container.querySelectorAll("details[data-lens-detail][open]")].map(item => item.dataset.lensDetail))
    : new Set();
  container.replaceChildren(...content);
  container.dataset.interaction = selection;
  for (const details of container.querySelectorAll("details[data-lens-detail]")) {
    details.open = open.has(details.dataset.lensDetail);
  }
}
