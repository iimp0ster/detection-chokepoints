"""Build the private offline catalog. Open index.html directly in a desktop browser."""
import argparse
import base64
from html import escape
import json
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

from model import HERE, ROOT, load_pilots

MODULES = ("behavior-graph", "lens-graph", "lens-evidence", "lens-inspector", "catalog-terrain", "terrain-graph-layout", "catalog-lens")
STYLES = ("style", "theme-arcade", "trend-behavior", "lens-graph", "chokepoint-exercise", "catalog-terrain-map")


def data_uri(mime, raw):
    return "data:" + mime + ";base64," + base64.b64encode(raw).decode("ascii")


def module_map():
    imports = {}
    for module in MODULES:
        source = (ROOT / f"assets/js/{module}.mjs").read_text("utf8")
        source = re.sub(r'from "\./([\w-]+)\.mjs"', r'from "pilot/\1"', source)
        imports["pilot/" + module] = data_uri("text/javascript", source.encode())
    return json.dumps({"imports": imports})


def make_offline(html, imports):
    fallback = []
    def stylesheet(match):
        name = match[1]
        if name not in STYLES:
            raise ValueError("Unexpected pilot stylesheet")
        css = (ROOT / f"assets/css/{name}.css").read_text("utf8")
        # Reuse the site and kit light palettes when scripting is unavailable.
        for selector in ('[data-theme="light"]', '[data-theme=light] .terrain-map'):
            for block in re.findall(r"(?:^|\n)" + re.escape(selector) + r"\s*(\{[^{}]*\})", css):
                fallback.append(selector.replace('[data-theme="light"]', 'html').replace('[data-theme=light]', 'html') + block)
        def font(m):
            raw = (ROOT / "assets/fonts" / m[1]).read_bytes()
            return "url(" + data_uri("font/woff2", raw) + ")"
        css = re.sub(r"url\(['\"]?\.\./fonts/([\w-]+\.woff2)['\"]?\)", font, css)
        return "<style>" + css + "</style>"
    html = re.sub(r'<link rel="stylesheet" href="/assets/css/([\w-]+)\.css"\s*/?>', stylesheet, html)
    css = "html{color-scheme:light}" + "".join(fallback)
    html = html.replace("</head>", '<noscript><style media="(prefers-color-scheme: light)">' + css + "</style></noscript></head>")
    entry = '<script type="module" src="/assets/js/catalog-lens.mjs"></script>'
    if entry not in html:
        raise ValueError("Missing catalog entry point")
    return html.replace(entry, '<script type="importmap">' + imports + '</script><script type="module">import "pilot/catalog-lens";</script>')


def build(destination):
    models = load_pilots()
    imports = module_map()
    with TemporaryDirectory() as temp:
        source = Path(temp)
        (source / "_includes").mkdir()
        for name in ["catalog-lens.html","catalog-terrain-content.html","catalog-terrain-map.html","lens-graph-styles.html","lens-graph-canvas.html"]:
            shutil.copyfile(ROOT / "_includes" / name, source / "_includes" / name)
        layout = (ROOT / "_layouts/chokepoint.html").read_text("utf8")
        (source / "_includes/catalog-page-style.css").write_text(layout.split("<style>",1)[1].split("</style>",1)[0],"utf8")
        (source / "_data").mkdir()
        (source / "_data/pilots.json").write_text(json.dumps(models),"utf8")
        page = (HERE / "page.html").read_text("utf8")
        for slug in models:
            (source / (slug + ".html")).write_text(page.replace("layout: null", f"layout: null\nslug: {slug}\npermalink: /chokepoints/{slug}/"), "utf8")
        command = [shutil.which("bundle"), "exec", "jekyll", "build", "--source", str(source),
                   "--destination", str(source / "_site"), "--disable-disk-cache"]
        subprocess.run(command, cwd=ROOT, check=True)
        for slug in models:
            path = Path("chokepoints", slug, "index.html")
            target = destination / path
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_text(make_offline((source / "_site" / path).read_text("utf8"), imports),"utf8")
    links = "".join(f'<li><a href="chokepoints/{slug}/index.html">{escape(m["title"])}</a></li>' for slug,m in models.items())
    (destination / "index.html").write_text('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Detection Chokepoints terrain catalog</title><main><h1>Detection Chokepoints terrain catalog</h1><ul>'+links+'</ul></main></html>',"utf8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    build(parser.parse_args().destination.resolve())
