"""Compare practitioner records with rendered HTML. Reports contain field names and digests only."""
import csv
from functools import cached_property
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path

import yaml


class Element:
    def __init__(self, tag, attrs):
        self.tag = tag
        self.attrs = dict(attrs)
        self.children = []

    @cached_property
    def text(self):
        return "".join(c.text if isinstance(c, Element) else c for c in self.children)

    def descendants(self, tag=None):
        for child in self.children:
            if isinstance(child, Element):
                if tag is None or child.tag == tag:
                    yield child
                yield from child.descendants(tag)


class Document(HTMLParser):
    void = set("area base br col embed hr img input link meta param source track wbr".split())

    def __init__(self, html):
        super().__init__()
        self.root = Element("document", [])
        self.stack = [self.root]
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        node = Element(tag, attrs)
        self.stack[-1].children.append(node)
        if tag not in self.void:
            self.stack.append(node)

    def handle_endtag(self, tag):
        for i in range(len(self.stack)-1, 0, -1):
            if self.stack[i].tag == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if self.stack[-1].tag not in {"script", "style"}:
            self.stack[-1].children.append(data)


def norm(text):
    return " ".join(text.split())


def digest(text):
    return sha256(text.encode()).hexdigest()


def check_artifact(block, expected_path, root, site):
    assert block.attrs.get("data-rule-path") == expected_path, ("artifact path", expected_path)
    source = (root / expected_path).read_bytes()
    (code,) = block.descendants("code")
    assert code.text.encode() == source, ("inline source differs", expected_path)
    (copy,) = block.descendants("button")
    assert "data-copy-rule" in copy.attrs and copy.attrs.get("onclick") == "copyCode(this)"
    links = list(block.descendants("a"))
    assert any(a.attrs["href"].endswith("/blob/main/" + expected_path) for a in links)
    (download,) = [a for a in links if "download" in a.attrs]
    relative = "assets/catalog-rules/" + expected_path
    assert download.attrs["href"].endswith("/" + relative)
    assert (site / relative).read_bytes() == source, ("download differs", expected_path)


def verify_content(base, site, output=None, previous=None):
    """base and site are built _site directories beside their respective source trees."""
    rows = []
    for old_file in sorted(base.glob("chokepoints/*/index.html")):
        slug = old_file.parent.name
        old = Document(old_file.read_text("utf8")).root
        new = Document((site / old_file.relative_to(base)).read_text("utf8")).root
        old_text = norm(old.text)
        prior_text = norm(Document((previous / old_file.relative_to(base)).read_text("utf8")).root.text) if previous else None
        records = {n.attrs["data-record"]: n for n in new.descendants("details") if "data-record" in n.attrs}

        def item(key, field, value, node, replacement=None, status="Relocated"):
            expected = replacement if replacement is not None else value
            assert norm(expected) and norm(expected) in norm(node.text), (slug, key, field, "missing rendered content")
            rows.append([slug, key, field, status, "yes" if norm(value) in old_text else "no",
                         ("yes" if norm(value) in prior_text else "no") if prior_text is not None else "unchecked",
                         digest(value), digest(expected), node.attrs.get("id", node.attrs.get("data-record", key))])

        if slug == "container-escape-variations":
            # This custom profile kept its own log cards, replay and downloadable rules.
            by_id = {n.attrs["id"]: n for n in new.descendants() if "id" in n.attrs}
            for node in old.descendants("details"):
                key = node.attrs.get("id","")
                if key.startswith("log-"):
                    item(key, "log example and interpretation", node.text, by_id[key], status="Preserved")
            for idx, node in enumerate(old.descendants("pre")):
                item(f"source-{idx+1}", "example or artifact", node.text, new, status="Preserved")
            assert any(r[0] == slug for r in rows)
            continue

        source, = (base.parent / "chokepoints").glob("*/" + slug + ".yml")
        entry = yaml.safe_load(source.read_bytes())
        revisions = yaml.safe_load((site.parent / "_data/practitioner_revisions.yml").read_bytes()).get(slug,{})
        def reviewed_field(key, field, value, node, address):
            edit = revisions.get(address)
            if edit:
                assert digest(value) == edit["source"], (slug, address, "stale editorial revision")
                item(key,field,value,node,edit["text"],"Revised for technical accuracy")
            else:
                item(key,field,value,node)

        scope = yaml.safe_load((site.parent / "_data/practitioner_scope.yml").read_bytes())[slug]
        for idx, value in enumerate(entry.get("Prerequisites", []), 1):
            if isinstance(value, dict):
                value = "; ".join(f"{k}: {v}" for k,v in value.items())
            reviewed_field("prerequisites", str(idx), value, records["prerequisites"], f"Prerequisites.{idx}")
        for idx, stage in enumerate(entry["Chokepoints"], 1):
            key = f"stage-{idx}"
            node = records[key]
            for field in ["Stage","Input","Observable"]:
                if stage.get(field):
                    reviewed_field(key,field,stage[field],node,f"Chokepoints.{idx}.{field}")
            for field in ["Invariant","WhyCantBypass","BypassNote"]:
                if stage.get(field):
                    value = stage[field]
                    if norm(value) in norm(node.text):
                        item(key,field,value,node)
                    else:
                        item(key,field,value,node,scope[stage["Stage"]],"Revised for technical accuracy")
            for i, value in enumerate(stage.get("LogSources", [])):
                item(key,f"LogSources[{i}]",value,node)
            for field in ["Title","Log","KeySignal"]:
                value = (stage.get("TruePositive") or {}).get(field)
                if value:
                    item(key,"TruePositive."+field,value,node)
                    if field == "Log":
                        assert any(c.text == value for c in node.descendants("code")), (slug,key,"log bytes")
            if stage.get("SigmaRef"):
                item(key,"SigmaRef",stage["SigmaRef"],new,status="Relocated")
        for group, prefix in [("Detections","detection"),("EarlyDetections","early")]:
            for idx, r in enumerate(entry.get(group, []),1):
                key = f"{prefix}-{idx}"
                node = records[key]
                for field in ["Level","Layer","Description","Logic","UseCase","Notes","CorrelationNote","ExpectedFPRate"]:
                    if r.get(field):
                        if field == "ExpectedFPRate":
                            assert "qualitative estimate" in node.text
                            item(key,field,r[field],node,status="Revised for technical accuracy")
                        else:
                            reviewed_field(key,field,r[field],node,f"{group}.{idx}.{field}")
                for i, value in enumerate(r.get("LogSources", [])):
                    item(key,f"LogSources[{i}]",value,node)
                for field, value in (r.get("Validation") or {}).items():
                    if not value:
                        continue
                    for part in value if isinstance(value,list) else [value]:
                        item(key,"Validation."+field,str(part),node)
                paths = [r[field] for field in ("SigmaRule","IokRule") if r.get(field)]
                blocks = [b for b in node.descendants() if "data-rule-path" in b.attrs]
                assert len(blocks) == len(paths), (slug,key,"rule count")
                for block,path in zip(blocks,paths):
                    check_artifact(block,path,base.parent,site)
                    item(key,"rule path",path,node)
                    item(key,"inline source, copy and download",(base.parent/path).read_bytes().decode(),block)
        for section in entry.get("RequiredCorrelation", {}).values():
            for field,value in section.items():
                item("correlation",field,value,records["correlation"])
        for block in new.descendants():
            if "data-rule-path" in block.attrs:
                check_artifact(block,block.attrs["data-rule-path"],base.parent,site)
        if entry.get("NoStandaloneSigmaRationale"):
            item("catalog-resources","NoStandaloneSigmaRationale",entry["NoStandaloneSigmaRationale"],new)
        if entry.get("ValidationContract"):
            item("catalog-resources","ValidationContract",entry["ValidationContract"]["Description"],new)
    assert len({r[0] for r in rows}) == 19
    if output:
        with Path(output).open("w",encoding="utf8",newline="") as handle:
            writer = csv.writer(handle,delimiter="\t",lineterminator="\n")
            writer.writerow(["entry","record","field","disposition","present_in_baseline_html","present_in_prior_candidate_html","source_sha256","rendered_value_sha256","destination"])
            writer.writerows(rows)
    print(f"Verified {len(rows)} practitioner items across 19 pages.")
    return rows

