export const excludedCatalogProfiles = ["c2-service-relationship-correlation"];

const profile = (family, question, limit, options = {}) => ({
  family, question, limit, classification:"behavioral",
  boundaryLabels:{identity:"Identity and session",endpoint:"Endpoint process",platform:"Native platform",resource:"Resource or result"},
  ...options
});

export const catalogProfiles = {
  "aitm-device-prt-enrollment":profile("identity","Which identity, device and decision relationships are actually observed?",
    "Registration does not establish PRT acquisition or later protected-resource access."),
  "aitm-websocket-relay":profile("identity","Which browser, intermediary and identity-provider relationship is supported?",
    "Transport observation does not establish session continuity or downstream tenant operations."),
  "aws-credential-permission-enumeration":profile("identity","Which principal, request and service result can the selected evidence establish?",
    "Identity lookup and management requests do not establish effective permissions, object access or wider effects.",
    {primaryCase:"sysdig-aws-caller-and-management-requests",representative:true}),
  "browser-credential-theft":profile("endpoint","Which process-to-browser-resource relationship is observed?",
    "Targeting or reading an object does not establish plaintext recovery, transfer or reuse."),
  "byosi-scripting-interpreters":profile("endpoint","Which runtime, input and resulting activity are separately supported?",
    "Runtime availability does not establish a particular script input or downstream effect."),
  "clickfix-techniques":profile("endpoint","Which delivery and execution relationships are source-qualified?",
    "A lure or prompt does not establish execution or downstream effects."),
  "container-escape-variations":profile("compound","Which workload, host-side service, reader and resource identities are qualified?",
    "Requester and reader identity remain separate. Resource metadata does not establish bytes or disclosure.",
    {classification:"behavioral-research"}),
  "edr-bypass-techniques":profile("platform","Which native state is observed, and which protection conclusion remains unsupported?",
    "Driver admission, component state, policy effect, instrumentation and receiver health answer different claims.",
    {primaryCase:"defender-tamper-protection-windows",representative:true}),
  "graph-api-recon-burst":profile("identity","Which authorization context and API request group is supported?",
    "A request burst does not establish resource access or privilege outcomes."),
  "lsass-credential-dumping":profile("endpoint","Which process-to-protected-memory relationship is observed?",
    "A handle or memory-access observation does not establish recovered credentials or later use."),
  "oauth-device-code-phishing":profile("identity","Which request, approval, issuance and resource-use boundaries are supported?",
    "Grant request, approval, token issuance and protected-resource use require separate observations."),
  "ransomware-service-manipulation":profile("platform","Which service-control request and verified state are available?",
    "An accepted control or stop result does not establish coverage loss or encryption."),
  "remote-execution-tools":profile("compound","Which principal, destination service and target process relationships are supported?",
    "Registration, activation, caller attribution and target effect require separate evidence."),
  "renamed-rmm-tools":profile("endpoint","Which process, session and metadata relationships are supported?",
    "Filename or signed-client identity does not establish operator attribution or authorization."),
  "scheduled-task-job-scheduled-task":profile("platform","Which scheduler registration and result relationships are supported?",
    "Registration does not establish eventual execution, actor attribution or effect."),
  "ssh-land-and-run":profile("endpoint","Which staged-file and process-consumption relationship is supported?",
    "Qualified consumption remains separate from file provenance and writer attribution."),
  "trusted-binary-dll-sideloading":profile("endpoint","Which process-to-module mapping is reported across the modeled loader alternatives?",
    "The mapping leaves loader request, search decision, entry-point execution, intent and later effects unresolved.",
    {primaryCase:"hazybeacon-module-map",representative:true}),
  "web-shells":profile("compound","Which request, runtime and file or child-process relationship is supported?",
    "An in-process operation does not establish child ancestry, response content or later effects.")
};

export const catalogSlugs = Object.freeze(Object.keys(catalogProfiles).sort());

export function profileFor(slug) {
  const value = catalogProfiles[slug];
  if (!value) throw new Error(`No visualization profile for ${slug}`);
  return value;
}
