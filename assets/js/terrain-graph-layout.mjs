// Arrange the existing renderer's controls in component coordinates after fonts and badges settle.
function boxOf(element, origin, scale) {
  const rect = element.getBoundingClientRect();
  return {x:(rect.left-origin.left)/scale, y:(rect.top-origin.top)/scale,
          w:rect.width/scale, h:rect.height/scale};
}

function intersects(a,b) {
  return a.x < b.x+b.w+2 && a.x+a.w+2 > b.x && a.y < b.y+b.h+2 && a.y+a.h+2 > b.y;
}

export function arrangeTerrainGraph(graph) {
  for (const section of new Set([...graph.nodes.values()].map(node=>node.parentElement))) {
    const origin = section.getBoundingClientRect();
    const scale = origin.width/section.offsetWidth;
    const obstacles = [...section.querySelectorAll(".behavior-node")].map(node=>boxOf(node,origin,scale));
    const controls = [...graph.relationships.values()].filter(c=>c.button.parentElement===section);
    const markers = [];
    for (const {anchor,line} of controls) {
      const length = line.getTotalLength();
      let chosen;
      for(let i=0;i<99;i++) {
        const fraction = .5 + (i % 2 ? 1 : -1)*Math.ceil(i/2)/100;
        const point = line.getPointAtLength(length*fraction);
        const box = {x:point.x-8,y:point.y-8,w:16,h:16};
        if(obstacles.some(other=>intersects(box,other))) continue;
        chosen = point;
        obstacles.push(box);
        break;
      }
      if(chosen) anchor.setAttribute("transform",`translate(${chosen.x} ${chosen.y})`);
      markers.push(chosen);
    }
    controls.forEach(({button,line},index)=>{
      const copy = button.querySelector(".behavior-connector-copy");
      const current = boxOf(copy,origin,scale);
      const left = parseFloat(button.style.left);
      const top = parseFloat(button.style.top);
      const original = button.dataset.layoutOrigin || (button.dataset.layoutOrigin = [left,top].join(","));
      const [ox,oy] = original.split(",").map(Number);
      const desired = {...current,x:current.x+ox-left,y:current.y+oy-top};
      let best, cost=Infinity;
      function consider(x,y) {
        const box = {...desired,x,y};
        const distance = (x-desired.x)**2+(y-desired.y)**2;
        if(distance>=cost || x<0 || y<0 || x+box.w>section.offsetWidth || y+box.h>section.offsetHeight ||
           obstacles.some(other=>intersects(box,other))) return;
        cost=distance;
        best=box;
      }
      consider(desired.x,desired.y);
      if(cost!==0) {
        for(let y=1;y<section.offsetHeight-current.h;y+=4) {
          for(let x=1;x<section.offsetWidth-current.w;x+=4) consider(x,y);
        }
      }
      if(!best) return;
      button.style.left=(left+best.x-current.x)+"px";
      button.style.top=(top+best.y-current.y)+"px";
      obstacles.push(best);
      const marker=markers[index];
      if(!marker) return;
      const ns="http://www.w3.org/2000/svg";
      const leader=line.parentNode.querySelector('[data-terrain-leader="'+index+'"]') || document.createElementNS(ns,"path");
      leader.dataset.terrainLeader=index;
      leader.setAttribute("class","behavior-label-leader");
      leader.setAttribute("d",`M ${marker.x} ${marker.y} L ${best.x+best.w/2} ${best.y+best.h/2}`);
      line.before(leader);
    });
  }
}
