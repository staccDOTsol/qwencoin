"""Build one offline HTML page from a verified PNG and the browser validators."""
import base64
from pathlib import Path
import sys

root = Path(__file__).resolve().parent


def page(png):
    data = base64.b64encode(Path(png).read_bytes()).decode()
    header = (root / "index.html").read_text().split('<section class="card">')[0]
    header = header.replace('<link rel="stylesheet" href="style.css">', '<style>' +
                            (root / "style.css").read_text() + '</style>')
    header = header.replace("<title>", """<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'">
<title>""")
    header += """<section class="card">
    <div class="row"><span class="eyebrow" id="role">PNG capsule</span><span class="badge" id="state">Checking</span></div>
    <div class="hero"><strong id="height">0</strong> blocks</div>
    <code id="hash"></code>
    <div class="stats">
      <div><small>WASM</small><b id="valid">Checking</b></div>
      <div><small>WebRTC</small><b id="rtc">Offline</b></div>
      <div><small>Network</small><b>Regtest</b></div>
    </div>
    <button class="cta" id="sync" disabled>Sync to new window <span>↗</span></button>
    <button id="save" hidden>Open another PNG</button>
    <input type="file" accept="image/png" hidden id="file">
    <p id="notice" role="alert" hidden></p>
    <p class="note">Saved blocks · Live peer transfer · No native node</p>
    </section></main>"""
    for name in ["qwen-kernels", "regtest-headers", "regtest-blocks", "regtest-utxo"]:
        header += "<script>" + (root / "preview" / (name + ".js")).read_text() + "</script>\n"
    header += '<script type="module">\n'
    for name in ["blocks.js", "capsule.js", "standalone.js"]:
        src = (root / name).read_text()
        header += "\n".join(line.removeprefix("export ") for line in src.splitlines()
                            if not line.startswith("import ")) + "\n"
    notices = "\n".join(p.read_text() for p in (
        root.parent / "LICENSE", root / "preview" / "Bitcoin-Core-MIT.txt",
        root / "preview" / "secp256k1-MIT.txt"))
    return header.replace("CAPSULE_BASE64", data) + "</script></html>\n<!--\n" + notices + "\n-->\n"


if __name__ == "__main__":
    Path(sys.argv[2]).write_text(page(sys.argv[1]))
