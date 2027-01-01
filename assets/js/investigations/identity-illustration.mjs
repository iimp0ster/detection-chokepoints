import {artElement,artObject} from "./illustration-objects.mjs";

export function createIdentityScene() {
  const art = artElement("svg",{viewBox:"0 0 400 284","aria-hidden":"true",focusable:"false"});
  art.append(
    artElement("path",{class:"ill-platform",
      d:"M29 16h342a13 13 0 0 1 13 13v107a15 15 0 0 1-15 15H31a15 15 0 0 1-15-15V29a13 13 0 0 1 13-13Z"}),
    artElement("text",{class:"ill-small ill-muted",x:30,y:39},"AUTHENTICATION"),
    artElement("path",{class:"ill-surface",d:"M18 184H382v72l-15 12H33l-15-12Z"}),
    artElement("rect",{class:"ill-platform",x:18,y:178,width:364,height:79,rx:14})
  );

  const request = artElement("g",{"data-layer":"request"});
  request.append(
    artObject("endpoint",{x:30,y:46,scale:.87}),
    artObject("network",{x:109,y:59,scale:.48}),
    artElement("path",{class:"ill-wire",d:"M156 82h102m-7-6 7 6-7 6"})
  );
  art.append(
    request,
    artElement("text",{class:"ill-small ill-muted",x:207,y:72,"text-anchor":"middle"},"Sign-in request"),
    artElement("text",{class:"ill-label ill-ink",x:32,y:125},"Client on network"),
    artObject("identity",{x:269,y:44,scale:.94,layer:"decision"}),
    artElement("text",{class:"ill-label ill-ink",x:306,y:125,"text-anchor":"middle"},"Identity platform"),
    artObject("cloud",{x:33,y:186,scale:.93,layer:"workload"}),
    artElement("text",{class:"ill-small ill-muted",x:147,y:202},"SEPARATE SCOPE"),
    artElement("text",{class:"ill-label ill-ink",x:147,y:223},"Protected cloud workload"),
    artElement("text",{class:"ill-small ill-muted",x:147,y:241},"Requires workload evidence")
  );

  return {
    title:"Identity and protected resources",
    description:"A conceptual walkthrough of an authentication boundary and a separate workload boundary.",
    art,
    steps:[
      {key:"request",title:"Authentication request",description:"A client submits a sign-in request to the identity platform."},
      {key:"decision",title:"Identity decision",description:"The sign-in result records the identity decision. Session continuity and workload actions require their own evidence."},
      {key:"workload",title:"Workload evidence",description:"Use independent workload evidence to assess a protected-resource action and a qualified join to attribute it to a session."}
    ]
  };
}
