export const el = (tag, text, cls) => {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
};
export function facts(rows) {
  const list = el("dl", undefined, "investigation-fields");
  for (const [key, value] of rows) list.append(el("dt", key), el("dd", value === undefined ? "" : String(value)));
  return list;
}
export function disclosure(title, ...parts) {
  const details = el("details");
  details.append(el("summary", title), ...parts);
  return details;
}
