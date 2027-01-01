const namespace = "http://www.w3.org/2000/svg";

export function artElement(tag, attributes = {}, content) {
  const node = document.createElementNS(namespace,tag);
  for (const [name,value] of Object.entries(attributes)) node.setAttribute(name,value);
  if (content !== undefined) node.textContent = content;
  return node;
}

const path = (d,tone = "ink") => artElement("path",{d,class:"ill-i-"+tone});
const rect = (x,y,width,height,rx,tone = "face") => artElement("rect",{x,y,width,height,rx,class:"ill-i-"+tone});
const dot = (cx,cy,r,tone = "accent") => artElement("circle",{cx,cy,r,class:"ill-i-"+tone});
const ellipse = (cx,cy,rx,ry,tone) => artElement("ellipse",{cx,cy,rx,ry,class:"ill-i-"+tone});

const objects = {
  endpoint:() => [
    ellipse(50,65,42,5,"shadow"),rect(12,8,76,44,8,"bevel"),rect(17,6,66,42,6),rect(22,12,56,29,4,"inset"),
    path("M11 48h78l8 9a3 3 0 0 1-3 4H6a3 3 0 0 1-3-4Z","bevel"),path("M35 52h30l3 5H32Z","accent"),
    path("M29 21h15m-15 7h10","detail"),dot(71,33,2)
  ],
  server:() => [
    ellipse(50,66,40,5,"shadow"),rect(19,5,62,58,8,"bevel"),rect(24,4,52,55,6),
    ...[12,27,42].flatMap(y => [rect(30,y,40,10,3,"inset"),path(`M35 ${y+5}h11`,"detail"),dot(64,y+5,1.7)])
  ],
  process:() => [
    ellipse(50,64,37,5,"shadow"),rect(11,13,73,45,8,"bevel"),rect(17,7,73,45,7),rect(22,20,63,26,3,"inset"),
    path("M30 27l7 6-7 6m14 0h16","accent-line"),dot(25,13,1.4),dot(30,13,1.4,"detail"),dot(35,13,1.4,"detail")
  ],
  kernel:() => [
    ellipse(50,64,37,6,"shadow"),path("M12 35l35-21a6 6 0 0 1 6 0l35 21v7a5 5 0 0 1-2 4L53 66a6 6 0 0 1-6 0L14 46a5 5 0 0 1-2-4Z","bevel"),
    path("M14 33 47 13a6 6 0 0 1 6 0l33 20a4 4 0 0 1 0 7L53 60a6 6 0 0 1-6 0L14 40a4 4 0 0 1 0-7Z","face"),
    path("M36 35l14-9 14 9-14 9Z","inset"),path("M26 35l8 5m3 2 7 4m14 0 7-4m3-2 7-5M45 22l5-3 5 3","detail"),
    path("M43 35l7-4 7 4-7 4Z","accent")
  ],
  file:() => [
    ellipse(50,64,33,5,"shadow"),
    path("M25 14a5 5 0 0 1 5-5h32l18 16v30a6 6 0 0 1-6 6H31a6 6 0 0 1-6-6Z","bevel"),
    path("M22 11a5 5 0 0 1 5-5h31l17 15v30a6 6 0 0 1-6 6H28a6 6 0 0 1-6-6Z","face"),
    path("M57 7v14h17","detail"),path("M33 29h23m-23 8h29m-29 8h18","accent-line")
  ],
  storage:() => [
    ellipse(50,64,37,6,"shadow"),path("M23 19h54v32c0 9-12 14-27 14s-27-5-27-14Z","bevel"),
    path("M23 15h54v32c0 8-12 14-27 14s-27-6-27-14Z","face"),ellipse(50,15,27,11,"inset"),
    path("M23 29c0 7 12 12 27 12s27-5 27-12m-54 13c0 7 12 12 27 12s27-5 27-12","detail"),dot(65,47,1.7)
  ],
  network:() => [
    path("M16 47 46 16l33 12-13 33-50-14m30-31 20 45","detail"),
    dot(16,47,7,"face"),dot(46,16,8,"face"),dot(79,28,6,"face"),dot(66,61,7,"face"),dot(46,16,3.4)
  ],
  identity:() => [
    ellipse(51,65,36,5,"shadow"),rect(17,8,65,53,8,"bevel"),rect(13,4,64,52,7),rect(19,11,51,37,5,"inset"),
    dot(36,23,5,"accent"),path("M27 38a9 9 0 0 1 18 0Z","accent"),path("M51 22h12m-12 8h10m-10 7h8","detail"),
    dot(74,49,11,"face"),path("M70 47h8m-8 4h5","accent-line")
  ],
  cloud:() => [
    ellipse(50,65,38,5,"shadow"),path("M18 52c-9 0-15-6-15-13 0-8 7-14 15-14l4 1C25 12 35 7 46 7c12 0 21 7 25 18 2-1 5-2 8-2a15 15 0 0 1 1 30Z","bevel"),
    path("M18 47c-8 0-13-5-13-11 0-8 6-13 13-13 2 0 4 0 6 1C27 13 36 5 47 5c12 0 21 7 25 17l7-2a14 14 0 0 1 0 28Z","face"),
    rect(34,26,31,29,5,"inset"),path("M39 36h21m-21 10h21","detail"),dot(55,31,1.2),dot(55,41,1.2),dot(55,51,1.2)
  ],
  packet:() => [
    ellipse(50,64,37,5,"shadow"),rect(14,18,70,39,8,"bevel"),rect(18,13,65,39,7),path("M21 18l29 20 29-20m-57 29 18-12m39 12L61 35","detail"),
    path("M8 29H2m6 10H5","accent-line"),dot(85,14,6,"accent")
  ],
  evidence:() => [
    ellipse(50,64,34,6,"shadow"),rect(24,7,54,56,6,"bevel"),rect(19,4,54,54,6),rect(25,10,42,40,4,"inset"),
    path("M32 18h22m-22 8h26m-26 8h16","detail"),dot(69,46,12,"face"),path("M64 44h10m-10 4h7","accent-line")
  ]
};

export function artObject(kind,{x = 0,y = 0,scale = 1,layer} = {}) {
  const parts = objects[kind];
  if (!parts) throw new Error("Unknown technical illustration object "+kind);
  const graphic = artElement("g",{class:"ill-object","data-object":kind,transform:`translate(${x} ${y}) scale(${scale})`,
    ...(layer ? {"data-layer":layer} : {})});
  graphic.append(...parts());
  return graphic;
}
