// Optical glyphs share a 16-unit grid. Their shapes identify entity types,
// while the adjacent text and inspected record establish identity and scope.
const paths = {
  process:"M4 3.25h8a1.75 1.75 0 0 1 1.75 1.75v6A1.75 1.75 0 0 1 12 12.75H4A1.75 1.75 0 0 1 2.25 11V5A1.75 1.75 0 0 1 4 3.25ZM4.75 6.25 6.5 8l-1.75 1.75M8.5 9.75h2.75",
  file:"M4.5 2.25h4.7l3.05 3v7A1.5 1.5 0 0 1 10.75 13.75H4.5A1.75 1.75 0 0 1 2.75 12V4A1.75 1.75 0 0 1 4.5 2.25ZM9.25 2.5v3h2.75M5.5 8.25h4M5.5 10.75h4",
  session:"M7.25 6.5 9 4.75a2.5 2.5 0 0 1 3.54 3.54l-1.75 1.75M8.75 9.5 7 11.25a2.5 2.5 0 0 1-3.54-3.54l1.75-1.75M6.35 9.65l3.3-3.3",
  logon:"M8 2.5a2.2 2.2 0 1 0 0 4.4 2.2 2.2 0 0 0 0-4.4ZM3.1 13a4.9 4.9 0 0 1 9.8 0Z",
  "file-open":"M8 4.25 6.7 3H3.75A1.5 1.5 0 0 0 2.25 4.5v7.25a1.5 1.5 0 0 0 1.5 1.5h7a1.5 1.5 0 0 0 1.5-1.5V11M8.25 8h5.5m-2.5-2.5 2.5 2.5-2.5 2.5",
  storage:"M12.5 4.4c0 1.2-2 2.2-4.5 2.2s-4.5-1-4.5-2.2 2-2.15 4.5-2.15 4.5.95 4.5 2.15ZM3.5 4.4v7.1c0 1.2 2 2.25 4.5 2.25s4.5-1.05 4.5-2.25V4.4M3.5 7.95c0 1.2 2 2.2 4.5 2.2s4.5-1 4.5-2.2",
  host:"M3.75 3h8.5A1.5 1.5 0 0 1 13.75 4.5v5a1.5 1.5 0 0 1-1.5 1.5h-8.5A1.5 1.5 0 0 1 2.25 9.5v-5A1.5 1.5 0 0 1 3.75 3ZM8 11v2.25M5.25 13.25h5.5",
  cloud:"M4.45 12.25a2.85 2.85 0 1 1 .23-5.7 3.34 3.34 0 0 1 6.55.37 2.67 2.67 0 1 1 .56 5.33Z",
  network:"M8 2.25a1.7 1.7 0 1 0 0 3.4 1.7 1.7 0 0 0 0-3.4ZM3.5 10.3a1.7 1.7 0 1 0 0 3.4 1.7 1.7 0 0 0 0-3.4Zm9 0a1.7 1.7 0 1 0 0 3.4 1.7 1.7 0 0 0 0-3.4ZM7 5.4 4.4 10.5m4.65-5.1 2.6 5.1M5.2 12h5.6",
  boundary:"M4 3.5H3.5A1.5 1.5 0 0 0 2 5v6a1.5 1.5 0 0 0 1.5 1.5H4m8-9h.5A1.5 1.5 0 0 1 14 5v6a1.5 1.5 0 0 1-1.5 1.5H12M5.5 8h5m-2-2 2 2-2 2",
  module:"m8 2.5 5 2.7v5.6l-5 2.7-5-2.7V5.2L8 2.5Zm0 5.4 5-2.7M8 7.9 3 5.2m5 2.7v5.6",
  registry:"M3.75 3h8.5A1.5 1.5 0 0 1 13.75 4.5v7a1.5 1.5 0 0 1-1.5 1.5h-8.5A1.5 1.5 0 0 1 2.25 11.5v-7A1.5 1.5 0 0 1 3.75 3ZM2.5 7h11m-7-4v10",
  ipc:"M3 5.25h9.75m-2.5-2.5 2.5 2.5-2.5 2.5M13 10.75H3.25m2.5-2.5-2.5 2.5 2.5 2.5"
};

export function drawEntityIcon(kind, attributes = {}) {
  const ns = "http://www.w3.org/2000/svg";
  const icon = document.createElementNS(ns,"g");
  icon.setAttribute("aria-hidden","true");
  for (const [name,value] of Object.entries(attributes)) icon.setAttribute(name,value);
  const path = document.createElementNS(ns,"path");
  path.setAttribute("class","glyph");
  path.setAttribute("d",paths[kind] || paths.boundary);
  icon.append(path);
  return icon;
}
