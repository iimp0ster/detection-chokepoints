import {drawEntityIcon} from "../entity-icons.mjs";
import {visibleEdges} from "./adapter.mjs";

const ns = "http://www.w3.org/2000/svg";
const svg = (tag,attributes = {},text) => {
  const node = document.createElementNS(ns,tag);
  for (const [name,value] of Object.entries(attributes)) node.setAttribute(name,value);
  if (text !== undefined) node.textContent = text;
  return node;
};

const groups = ["identity","endpoint","platform","resource"];
const short = text => text.length > 27 ? text.slice(0,25) + "…" : text;

function sceneLayout(projection, edges, width) {
  const mobile = width < 620;
  const involved = new Set(edges.flatMap(edge => [edge.from,edge.to,...edge.inputs]));
  const candidates = projection.nodes.filter(node => !edges.length || involved.has(node.id));
  const byGroup = new Map(groups.map(group => [group,candidates.filter(node => node.group === group)]));
  const nonempty = groups.filter(group => byGroup.get(group).length);
  const box = mobile ? {width:Math.max(210,width-50),height:48} : {width:150,height:46};
  const positions = new Map();
  const boundaries = [];
  if (mobile) {
    let top = 18;
    for (const group of nonempty) {
      const rows = byGroup.get(group);
      const height = 31 + rows.length * 58;
      boundaries.push({group,x:10,y:top,width:width-20,height});
      rows.forEach((node,index) => positions.set(node.id,{x:25,y:top+24+index*58,...box}));
      top += height + 12;
    }
    return {width,height:Math.max(160,top+4),positions,boundaries,mobile};
  }
  const gap = 22;
  const columnWidth = Math.max(box.width+22,(width-20-gap*(nonempty.length-1))/Math.max(1,nonempty.length));
  let maxRows = 1;
  nonempty.forEach((group,column) => {
    const rows = byGroup.get(group);
    maxRows = Math.max(maxRows,rows.length);
    const x = 10 + column*(columnWidth+gap);
    boundaries.push({group,x,y:12,width:columnWidth,height:45+rows.length*60});
    rows.forEach((node,index) => positions.set(node.id,{x:x+(columnWidth-box.width)/2,y:42+index*60,...box}));
  });
  return {width,height:Math.max(170,67+maxRows*60),positions,boundaries,mobile};
}

function edgePath(from,to) {
  const start = {x:from.x+from.width,y:from.y+from.height/2};
  const end = {x:to.x,y:to.y+to.height/2};
  if (from.x >= to.x) {
    const downward = from.y <= to.y;
    const fromY = downward ? from.y+from.height : from.y;
    const toY = downward ? to.y : to.y+to.height;
    const center = fromY + (toY-fromY)/2;
    return `M ${from.x+from.width/2} ${fromY} V ${center} H ${to.x+to.width/2} V ${toY}`;
  }
  const bend = start.x + (end.x-start.x)/2;
  return `M ${start.x} ${start.y} C ${bend} ${start.y}, ${bend} ${end.y}, ${end.x} ${end.y}`;
}

function nodeGlyph(node,box,choose,selected) {
  const group = svg("g",{class:"catalog-entity",tabindex:"0",role:"button","data-entity":node.id,
    transform:`translate(${box.x} ${box.y})`,"aria-pressed":String(selected?.kind === "node" && selected.id === node.id)});
  group.append(svg("title",{},`${node.label} · ${node.type}`));
  group.append(svg("rect",{class:"catalog-entity-hit",width:box.width,height:box.height,rx:10}),
    svg("rect",{class:"catalog-entity-icon",x:7,y:9,width:28,height:28,rx:9}));
  group.append(drawEntityIcon(node.icon,{class:"catalog-glyph",transform:"translate(13 15)"}));
  const label = svg("text",{class:"catalog-entity-label",x:42,y:20},short(node.label));
  label.append(svg("title",{},node.label));
  group.append(label,svg("text",{class:"catalog-entity-type",x:42,y:35},node.type));
  const select = () => choose({kind:"node",id:node.id});
  group.addEventListener("click",select);
  group.addEventListener("keydown",event => {
    if (!["Enter"," "].includes(event.key) || event.repeat) return;
    event.preventDefault(); select();
  });
  return group;
}

export function renderCatalogGraph(root,projection,state,choose) {
  const width = Math.max(300,Math.floor(root.getBoundingClientRect().width || 920));
  const edges = visibleEdges(projection,state);
  const layout = sceneLayout(projection,edges,width);
  const graphic = svg("svg",{class:"catalog-adoption-scene",viewBox:`0 0 ${layout.width} ${layout.height}`,
    width:layout.width,height:layout.height,role:"group","aria-label":`${projection.title} qualified relationship graph`});
  const defs = svg("defs");
  const marker = svg("marker",{id:"catalog-adoption-arrow",viewBox:"0 0 8 8",refX:7,refY:4,
    markerWidth:7,markerHeight:7,orient:"auto",markerUnits:"userSpaceOnUse"});
  marker.append(svg("path",{d:"M1 1.5 6.5 4 1 6.5",class:"catalog-arrow"}));
  defs.append(marker); graphic.append(defs);
  for (const boundary of layout.boundaries) {
    graphic.append(svg("rect",{class:"catalog-boundary",x:boundary.x,y:boundary.y,width:boundary.width,height:boundary.height,rx:14}),
      svg("text",{class:"catalog-boundary-label",x:boundary.x+10,y:boundary.y+17},projection.profile.boundaryLabels[boundary.group]));
  }
  for (const edge of edges) {
    const from = layout.positions.get(edge.from), to = layout.positions.get(edge.to);
    if (!from || !to) continue;
    const evidence = state.caseId ? edge.evidence.find(item => item.caseId === state.caseId
      && (!state.routeId || item.route === state.routeId)) : null;
    const path = svg("path",{class:"catalog-connector",d:edgePath(from,to),"data-relationship":edge.id,
      "data-grade":evidence?.grade || "modeled","data-selected":String(state.selected?.kind === "edge" && state.selected.id === edge.id),
      "marker-end":"url(#catalog-adoption-arrow)","aria-hidden":"true"});
    path.append(svg("title",{},`${edge.id}: ${edge.label}`));
    const select = () => choose({kind:"edge",id:edge.id});
    path.addEventListener("click",select);
    const x = from.x < to.x ? (from.x+from.width+to.x)/2 : from.x+from.width/2+5;
    const y = from.x < to.x ? (from.y+from.height/2+to.y+to.height/2)/2-5 :
      (from.y+from.height+to.y)/2-4;
    const caption = svg("text",{class:"catalog-connector-label",x,y},short(edge.label));
    caption.append(svg("title",{},edge.label));
    graphic.append(path,caption);
  }
  for (const node of projection.nodes) {
    const box = layout.positions.get(node.id);
    if (box) graphic.append(nodeGlyph(node,box,choose,state.selected));
  }
  const relationshipList = document.createElement("div");
  relationshipList.className = "catalog-relationship-list";
  relationshipList.setAttribute("role","group");
  relationshipList.setAttribute("aria-label","Visible behavioral relationships");
  for (const edge of edges) {
    const evidence = state.caseId ? edge.evidence.find(item => item.caseId === state.caseId
      && (!state.routeId || item.route === state.routeId)) : null;
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.relationshipButton = edge.id;
    button.setAttribute("aria-pressed",String(state.selected?.kind === "edge" && state.selected.id === edge.id));
    const label = document.createElement("strong"); label.textContent = edge.label;
    const qualifier = document.createElement("span"); qualifier.textContent = `${edge.operation} · ${evidence?.grade || "modeled"}`;
    button.append(label,qualifier);
    button.addEventListener("click",() => choose({kind:"edge",id:edge.id}));
    relationshipList.append(button);
  }
  root.replaceChildren(graphic,relationshipList);
  return {edges,layout};
}
