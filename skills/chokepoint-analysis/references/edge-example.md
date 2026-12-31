# From a decoy observation to a defensible detection

In this hypothetical example, a decoy feed reports a request pattern for a public-facing service. Use it to choose which owned service and time window to check. The feed counts alert rows in its own collection scope.

| Investigation decision | Terrain and suggested records | Claim supported |
| --- | --- | --- |
| Did it reach us? | External client → owned WAF or proxy → origin service. Check the trusted request ID or documented proxy-to-origin join, service identity, request shape, and WAF and origin decisions. | The local ingress or origin observed a matching request at its own boundary. |
| Did the service act? | Origin handler → device or workload boundary → affected process, object or resource. Check device or application audit, then independent process, file or state evidence. | A qualified operation or independently verified state change, scoped to the attributed resource. |
| What happened afterward? | Observed runtime or service activity → attributed egress → remote operation or receipt. Check process-linked DNS and network records, proxy result or receiving evidence when available. | A bound connection or retrieved object when evidenced. Remote purpose, delivered bytes and transfer each require their own corroboration. |

**Normalized shape.** A matching request reaches an owned service. The ingress and origin records identify how it was handled. A separate device, workload or resource record establishes what changed. Preserve denial, allowed-with-no-observed-effect and missing-coverage branches.

**Related.** Web Shells is a possible downstream investigation if the handling can be tied to a server-side request. C2 Service Relationship Correlation is another possible downstream investigation if a specific workload is tied to an outbound transaction. Same-worker activity, shared infrastructure and temporal proximity alone leave those joins open.
