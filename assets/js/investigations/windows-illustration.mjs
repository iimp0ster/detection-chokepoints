import {artElement, artObject} from "./illustration-objects.mjs";

function plane(y, depth, tone) {
  const platform = artElement("g",{"data-tone":tone,"aria-hidden":"true"});
  platform.append(
    artElement("path",{d:`M86 ${y+25}H353V${y+25+depth}H86L63 ${y+depth}V${y}Z`,
      fill:"var(--viz-enclosure)",stroke:"var(--viz-outline)","stroke-linejoin":"round"}),
    artElement("path",{d:`M63 ${y}H330L353 ${y+25}H86Z`,
      fill:"var(--viz-group)",stroke:"var(--viz-outline)","stroke-linejoin":"round"}),
    artElement("path",{d:`M86 ${y+25}H353`,stroke:"var(--viz-outline)"})
  );
  return platform;
}

function sceneLabel(x,y,heading,detail) {
  const label = artElement("g",{});
  label.append(
    artElement("text",{class:"ill-label ill-ink",x,y},heading),
    artElement("text",{class:"ill-small ill-muted",x,y:y+20},detail)
  );
  return label;
}

export function createWindowsScene() {
  const title = "Windows file access";
  const description = "Conceptual Digital Terrain. A user-mode process requests file access. Kernel handling and the resulting resource state are distinct evidence boundaries.";
  const steps = [
    {
      key:"request",
      title:"User-space request",
      description:"A user-mode process requests a file operation. Seeing the request does not establish whether Windows allowed it or what happened to the file."
    },
    {
      key:"decision",
      title:"Kernel handling",
      description:"The modeled request crosses into kernel mode. An access check can permit or deny access. Verify operation completion separately."
    },
    {
      key:"outcome",
      title:"File-state evidence",
      description:"Use independent file-state evidence to establish a change. Attribution of a verified change to the initiating process is a separate evidence question."
    }
  ];
  const art = artElement("svg",{viewBox:"0 0 400 330","aria-hidden":"true",focusable:"false"});
  art.append(
    artElement("path",{d:"M60 23H47Q35 23 35 35V304Q35 316 47 316H60",fill:"none",
      stroke:"var(--viz-outline)","stroke-width":"1.3"}),
    artElement("text",{class:"ill-small ill-muted",x:64,y:28},"Windows endpoint"),
    artElement("path",{d:"M48 126H98M143 126H353",fill:"none",stroke:"var(--viz-outline)",
      "stroke-dasharray":"3 5"}),
    artElement("text",{class:"ill-small ill-muted",x:245,y:118},"Mode boundary")
  );

  const request = artElement("g",{"data-layer":"request","data-tone":"operation"});
  request.append(
    plane(72,7,"operation"),
    artObject("process",{x:79,y:30,scale:.75}),
    sceneLabel(181,63,"User mode","Application process"),
    artElement("path",{class:"ill-wire",d:"M116 92V150M111 145L116 150L121 145",fill:"none",
      stroke:"var(--viz-accent)","stroke-linecap":"round","stroke-linejoin":"round"}),
    artElement("text",{class:"ill-small ill-muted",x:130,y:143},"File request")
  );

  const decision = artElement("g",{"data-layer":"decision","data-tone":"operation"});
  decision.append(
    plane(186,7,"operation"),
    artObject("kernel",{x:77,y:148,scale:.8}),
    sceneLabel(181,172,"Kernel mode","I/O and access checks")
  );

  const outcome = artElement("g",{"data-layer":"outcome","data-tone":"resource"});
  outcome.append(
    artElement("path",{d:"M54 237H353",stroke:"var(--viz-outline)","stroke-dasharray":"3 5"}),
    artObject("storage",{x:65,y:260,scale:.76}),
    artObject("file",{x:106,y:242,scale:.65}),
    sceneLabel(181,270,"Local file resource","Independent state evidence")
  );
  art.append(request,decision,outcome);
  return {title,description,art,steps};
}
