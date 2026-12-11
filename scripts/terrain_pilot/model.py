"""Read the public pilot contract and project one graph for Liquid and the catalog inspector."""
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator
import yaml

if __package__:
    from .cases import load_cases
    from .terrain_map import architecture_map
    from .telemetry_projection import load_projections
else:
    from cases import load_cases
    from terrain_map import architecture_map
    from telemetry_projection import load_projections

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).parent
SCHEMA = json.loads((ROOT / "schema/terrain-catalog.v2.schema.json").read_text("utf8"))
HOSTS = {"learn.microsoft.com", "www.php.net", "cloud.google.com", "docs.aws.amazon.com",
         "docs.docker.com", "www.sysdig.com", "labs.k7computing.com", "attack.mitre.org",
         "docs.python.org", "man7.org", "www.gnu.org", "www.rfc-editor.org", "security.googleblog.com"}
PILOTS = {"trusted-binary-dll-sideloading", "remote-execution-tools", "web-shells",
          "aws-credential-permission-enumeration", "container-escape-variations"}
UNSAFE = re.compile(r"(?i)(?:\b[a-z]:[\\/]|file://|/home/|/Users/|BEGIN [A-Z ]*PRIVATE KEY|<script|private-study:|raw-event:)")


CATALOG = PILOTS | {"byosi-scripting-interpreters","edr-bypass-techniques","lsass-credential-dumping",
                   "ransomware-service-manipulation","scheduled-task-job-scheduled-task","ssh-land-and-run",
                   "aitm-device-prt-enrollment","aitm-websocket-relay","browser-credential-theft",
                   "oauth-device-code-phishing","graph-api-recon-burst","c2-service-relationship-correlation",
                   "clickfix-techniques","renamed-rmm-tools"}
SHARED = json.loads((HERE / "platform-components.json").read_text("utf8"))


def check(value, message):
    if not value:
        raise ValueError(message)


def unique(items, label):
    values = list(items)
    check(len(set(values)) == len(values), f"Duplicate {label}")


# The pilot recognizes only these reviewed Sigma logsource/selection semantics.
# Introducing a new event class requires a reviewed boundary contract.
RULE_EVENTS = {
    ("windows", "image_load"): ("module_load", "sysmon", "image-load"),
    ("windows", "process_creation"): ("reported_process_spawn", "endpoint", "process-create"),
    ("windows", "system"): ("configuration_change", "scm", "service-install"),
    ("azure", "MicrosoftGraphActivityLogs"): ("api_request","graph","api-request"),
    ("windows", "security"): ("configuration_change","windows-security","task-create"),
    ("aws", "cloudtrail"): ("api_request", "cloudtrail", "management-event"),
}


def binding_index(data, rules):
    """A reviewed predicate belongs to one claim at a named behavioral boundary."""
    result = {ident: [] for ident in data["relationships"]}
    seen = set()
    for binding in data["reviewedBindings"]:
        rid, aid = binding["relationship"], binding["artifact"]
        check(rid in result and aid in rules, "Unknown binding endpoint")
        rel = data["relationships"][rid]
        p = rel["placement"]
        check(binding["placement"] == p["id"] and binding["claim"] == p["claimId"]
              and binding["kind"] == rel["kind"] and binding["operation"] == rel["operation"],
              "Binding contradicts the reviewed boundary")
        check((rid, aid) not in seen, "Duplicate artifact binding")
        seen.add((rid, aid))
        logsource = rules[aid]["logsource"]
        key = (logsource["product"], logsource.get("category", logsource.get("service")))
        family = RULE_EVENTS.get(key)
        if key == ("windows","system") and rules[aid]["detection"].get("selection_event",{}).get("EventID") == 7036:
            family = ("configuration_change","scm","service-state")
        check(family == (rel["kind"], binding["producer"], binding["eventFamily"]),
              "Predicate event family or behavior mismatch")
        native = []
        alternatives = []
        for role in p["roles"]:
            if role["role"] != "direct":
                continue
            surface = data["surfaces"][role["surface"]]
            same_origin = (surface["producer"], surface["family"]) == (binding["producer"], binding["eventFamily"])
            (native if same_origin else alternatives).append(role["surface"])
        check(native, "Bound predicate requires a direct matching provider and event family")
        check(set(binding["translationCandidates"]) <= set(alternatives), "Unmapped translation candidate")
        detection = rules[aid]["detection"]
        if family[2] == "service-install":
            check(detection.get("selection_service_install") == {"EventID": 7045},
                  "Service installation requires the reviewed 7045 selection")
        if key == ("aws", "cloudtrail"):
            check(binding["predicate"] == "selection_orientation" and rel["operation"] == "orient" and
                  detection.get("selection_orientation") == {"eventSource":"sts.amazonaws.com", "eventName":"GetCallerIdentity"},
                  "Identity orientation requires the scoped STS predicate")
        if key == ("windows","security"):
            check(detection.get("selection_event",{}).get("EventID") == 4698 and rel["operation"] == "register",
                  "Only reviewed task creation predicates belong at registration")
        names = binding["selections"]
        check(all(isinstance(detection.get(n), dict) for n in names), "Unknown Sigma selection")
        predicate = binding["predicate"]
        whole_rule = predicate == detection["condition"]
        check((whole_rule and set(names) == set(detection) - {"condition"}) or
              (not whole_rule and names == [predicate] and predicate in detection["condition"].split(" or ")),
              "Predicate does not describe the pinned Sigma selection")
        fields = {k.split("|")[0] for n in names for k in detection[n]}
        check(set(binding["fields"]) == fields, "Predicate field contract mismatch")
        result[rid].append({**binding, "matchingSurfaces": native, "alternativeSurfaces": binding["translationCandidates"]})
    return result


def validation_label(slug, ident, placement, reviewed_receipts):
    validation = placement["validation"]
    if validation["status"] == "unverified":
        return "Unverified"
    receipt = reviewed_receipts.get(validation["receipt"])
    check(receipt and (receipt["slug"], receipt["relationship"], receipt["placement"], receipt["claim"]) ==
          (slug, ident, placement["id"], placement["claimId"]), "Validation requires a reviewed receipt for this claim")
    check(receipt["scope"].strip() and receipt["result"].strip(), "Validation receipt lacks scope or result")
    return "Tested in scope · " + receipt["scope"] + ". " + receipt["result"]


def project(data, *, reviewed_receipts=None):
    Draft202012Validator(SCHEMA).validate(data)
    check(not UNSAFE.search(json.dumps(data, ensure_ascii=False)), "Private content marker")
    slug = data["slug"]
    check(slug in CATALOG, "Unknown catalog entry")
    for _, url in data["refs"].values():
        address = urlsplit(url)
        check(address.scheme == "https" and address.netloc in HOSTS and not address.query, "Unapproved source")
    check(data["tradecraft"][1] in data["refs"], "Unknown tradecraft citation")
    check(set(data["mapEmphasis"]) <= data["operations"].keys(), "Unknown map emphasis operation")
    shared = {k:SHARED[k]["label"] for k in {op["componentId"] for op in data["operations"].values()} if k in SHARED}
    check(not shared.keys() & data["components"].keys(), "Shared component redefined locally")
    data = {**data, "components": {**shared, **data["components"]}}
    operations = {}
    for ident, op in data["operations"].items():
        check(op["componentId"] in data["components"], "Unknown governing component")
        operations[ident] = {**op, "component":data["components"][op["componentId"]]}
        check(op["ref"] in data["refs"], "Unknown platform citation")
    entities, rels, routes = data["entities"], data["relationships"], data["routes"]
    artifacts, sources = data["artifacts"], data["surfaces"]
    unique((r["id"] for r in routes), "route")
    unique((r["placement"]["id"] for r in rels.values()), "placement")
    unique((r["placement"]["claimId"] for r in rels.values()), "claim")
    check(data["focus"] in rels, "Unknown selected boundary")
    unique((tuple(r["required"]) for r in routes), "required traversal")
    for lesson in data["lessons"]:
        check(lesson["relationship"] in rels and sum(a["correct"] for a in lesson["answers"]) == 1,
              "Invalid lesson relationship or answers")
    covered = set()
    for route in routes:
        must, extra = set(route["required"]), set(route["optional"])
        check(route["objective"] == data["objective"]["id"] and not must & extra
              and (must | extra) <= rels.keys(), "Invalid route or optional anchor")
        steps = [rels[ident] for ident in route["required"]]
        check(steps[0]["from"] == route["start"] and steps[-1]["to"] == route["arrival"] == data["objective"]["destination"], "Route endpoint mismatch")
        declared = {(h["before"], h["after"], h["resource"], h["actor"]) for h in route["handoffs"]}
        recipient_checks = {(h["before"],h["after"],h["resource"],h["actor"]) for h in route["handoffs"] if h["kind"]=="checked-at-recipient"}
        consumed = set()
        for before, after in zip(route["required"], route["required"][1:]):
            left, right = rels[before], rels[after]
            received = {h for h in recipient_checks if h[:2]==(before,after)}
            if received:
                for h in received:
                    check(h[3] == left["to"] == right["to"] and h[2] in left.get("outputs",[]) and
                          h[2] in right.get("inputs",[]), "Disconnected recipient handoff")
                consumed.update(received)
                continue
            if left["to"] == right["from"]:
                for resource in left.get("outputs",[]):
                    transfer = (before,after,resource,right["from"])
                    check(transfer in declared and resource in right.get("inputs",[]), "Disconnected transferred input")
                    consumed.add(transfer)
                continue
            handoff = (before, after, left["to"], right["from"])
            check(handoff in declared and left["from"] == right["from"] and left["to"] in right.get("inputs", []),
                  "Disconnected route handoff")
            consumed.add(handoff)
        check(consumed == declared, "Unused route handoff")
        covered.update(must | extra)
    check(covered == rels.keys(), "Relationship outside route scope")
    rules = {}
    for aid, artifact in artifacts.items():
        raw = (ROOT / artifact["path"]).read_bytes()
        rules[aid] = yaml.safe_load(raw)
        check(str(rules[aid]["id"]) == artifact["nativeId"]
              and sha256(raw).hexdigest() == artifact["digests"][-1], "Artifact identity changed")
    unique((a["nativeId"] for a in artifacts.values()), "artifact native ID")
    bindings = binding_index(data, rules)
    marker_labels = {
        "candidate": "C1 · Candidate placement",
        "boundary": "B1 · Boundary only",
        "unverified": "? · Placement unverified",
    }
    edges = []
    for ident, rel in rels.items():
        source, sink, op = rel["from"], rel["to"], rel["operation"]
        check(source in entities and sink in entities and source != sink and op in data["operations"], "Unknown endpoint or operation")
        check(entities[source]["type"] in {"process","identity","application"}, "Source must be an actor")
        if rel["kind"] in {"module_load", "reported_process_spawn"}:
            expected = "module" if rel["kind"] == "module_load" else "process"
            check(entities[source]["type"] == "process" and entities[sink]["type"] == expected, "Invalid process relationship")
        check(set(rel.get("inputs", []) + rel.get("outputs", [])) <= entities.keys(), "Unknown relationship input")
        p = rel["placement"]
        evidence = {}
        for row in p["roles"]:
            surface, role = row["surface"], row["role"]
            check(surface in sources and surface not in evidence.get(role, {}), "Invalid evidence surface")
            if role in {"relationship","outcome"}:
                origin = row.get("via")
                check(origin in rels and origin != ident, "Missing evidence origin")
                other = rels[origin]
                check(any(x["surface"] == surface and x["role"] == "direct" for x in other["placement"]["roles"]),
                      "Original direct evidence required")
                check(any(ident in r["required"] and origin in r["required"] and
                          ((r["required"].index(origin) < r["required"].index(ident)) == (role == "relationship"))
                          for r in routes), "Evidence order mismatch")
            else:
                check("via" not in row, "Direct evidence cannot be imported")
            evidence.setdefault(role, {})[surface] = {"note":row["note"]}
        for group in p["bundles"]:
            check(set(group) <= {x["surface"] for x in p["roles"]} and
                  any(s in evidence.get("direct", {}) for s in group), "Claim bundle needs direct evidence")
            origins = [(sources[s]["producer"],sources[s]["family"]) for s in group]
            unique(origins, "origin in candidate combination")
        # Both static and interactive strategy views consume this derived placement.
        p = {**p, "validationLabel": validation_label(slug, ident, p, reviewed_receipts or {}),
             "bindings": [b["artifact"] for b in bindings[ident]], "contracts": bindings[ident]}
        required = [r["label"] for r in routes if ident in r["required"]]
        optional = [r["label"] for r in routes if ident in r["optional"]]
        scope = " ".join(([f"Required on {', '.join(required)}."] if required else []) +
                         ([f"Optional on {', '.join(optional)}."] if optional else []))
        mechanism = operations[op]
        status = marker_labels[p["assessment"]]
        edges.append({"id":ident,"from":source,"to":sink,"label":rel["bridge"],"kind":rel["kind"],
                      "group":"routes","state":"contextual","boundary":rel["bridge"],"evidence":evidence,
                      "detail":scope,"limit":p["limit"],"stage":rel["bridge"],"stageHref":"#"+p["id"],
                      "mechanism":mechanism,"scope":scope,"placement":p,"candidateStatus":status})
    required_ops = [{rels[i]["operation"] for i in r["required"]} for r in routes]
    check(set(data["mapEmphasis"]) <= set.union(*required_ops), "Map emphasis requires a scoped required operation")
    common = set.intersection(*required_ops)
    cuts = []
    for operation in sorted(common):
        members = {i for r in routes for i in r["required"] if rels[i]["operation"] == operation}
        if len(members) > 1 and all(any(set(r["required"]) & members == {i} for r in routes) for i in members):
            cuts.append([rels[i]["bridge"] for i in rels if i in members])
    lanes = []
    for route in routes:
        transfers = {h["after"]: h for h in route["handoffs"]}
        steps = []
        for ident in route["required"]:
            handoff = transfers.get(ident)
            if handoff:
                actor = entities[handoff["actor"]]["label"]
                resource = entities[handoff["resource"]]["label"]
                handoff = {**handoff, "label": f"{actor} consumes “{resource}”. {handoff['reason']}"}
            steps.append({"id": ident, "operation": rels[ident]["operation"], "handoff": handoff,
                          "shared": rels[ident]["operation"] in common})
        lanes.append({**route, "steps": steps})
    assessments = {e["placement"]["assessment"] for e in edges}
    legend = " | ".join(label for assessment, label in marker_labels.items() if assessment in assessments)
    return {**data, "operations": operations, "terrainRoutes": lanes, "architectureMap": architecture_map(data),
            "markerLabels": marker_labels, "placementLegend": legend,
            "nodes":[{"id":i,"label":v["label"],"type":v["type"],"detail":v["label"]} for i,v in entities.items()],
            "edges":edges,"telemetry":sources,"groups":{"routes":"Modeled routes"},"format":"catalog-lens/terrain-pilot",
            "classification":"conceptual","scope":data["excluded"],"summary":"Choose a relationship to inspect its platform mechanism and possible evidence.",
            "collectiveCuts":cuts,"commonOperations":[i for i in data["operations"] if i in common]}


def load_catalog():
    paths = sorted((HERE / "entries").glob("*.json"))
    check({p.stem for p in paths} == CATALOG, "Incomplete catalog set")
    models = {}
    for path in paths:
        data = json.loads(path.read_text("utf8"))
        check(path.stem == data["slug"], "Pilot identity mismatch")
        model = project(data)
        applied = load_cases(path.stem, model)
        if applied:
            check(not UNSAFE.search(json.dumps(applied, ensure_ascii=False)), "Private applied evidence marker")
            model["appliedEvidence"] = applied
        models[path.stem] = model
    for path in (ROOT / "chokepoints").glob("*/*.yml"):
        model = models[path.stem]
        entry = yaml.safe_load(path.read_bytes())
        variant_scopes = model.get("appliedEvidence", {}).get("variantScopes")
        if variant_scopes is not None:
            check(set(variant_scopes) == {item.get("VariantId") for item in entry.get("Variations", [])},
                  "Incomplete historical variation summaries")
        references = {row.get(field) for key in ["Chokepoints","Detections","EarlyDetections"]
                      for row in entry.get(key,[]) for field in ["SigmaRef","SigmaRule","IokRule"] if row.get(field)}
        # Discovery populates downloads only. A relationship requires a reviewed contract.
        mapped = {model["artifacts"][b["artifact"]]["path"] for b in model["reviewedBindings"]}
        paths = {ROOT / name for name in references if name.startswith(("sigma-rules/","iok-rules/"))}
        for directory in {item.parent for item in paths if item.is_file()}:
            paths.update(directory.glob("*.yml"))
        model["inventory"] = [{"path":item.relative_to(ROOT).as_posix(),"mapped":item.relative_to(ROOT).as_posix() in mapped}
                              for item in sorted(paths) if item.is_file()]
    load_projections(models)
    return models


# Compatibility with the private pilot preview API.
load_pilots = load_catalog
