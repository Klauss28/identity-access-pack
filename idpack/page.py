"""One frame for every printable result (access report, inventory), so they look alike."""

import base64
import html
from pathlib import Path

ASSETS = Path(__file__).resolve().parent.parent / "assets"

CSS = """
:root{--ink:#14202e;--muted:#526173;--line:#d5dce5;--soft:#f3f6f9;--accent:#b4531a;--bad:#a3261c;--good:#1c6b45}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);background:#fff;font:15px/1.5 "Red Hat Text","Segoe UI",sans-serif}
main{max-width:1080px;margin:0 auto;padding:32px 20px 64px}
h1,h2,h3{font-family:"Red Hat Display","Segoe UI",sans-serif;line-height:1.2;margin:0 0 8px}
h1{font-size:30px}h2{font-size:21px;margin-top:36px}h3{font-size:16px;margin-top:20px}
p{margin:0 0 10px;max-width:72ch}.muted{color:var(--muted)}
.note{border:1px solid var(--line);background:var(--soft);border-radius:8px;padding:12px 14px;margin:16px 0}
.table{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:10px 0}
th,td{text-align:left;vertical-align:top;padding:7px 10px;border-bottom:1px solid var(--line)}
th{font-size:13px;color:var(--muted);font-weight:600}
.bad{color:var(--bad);font-weight:600}.good{color:var(--good);font-weight:600}
@media print{main{max-width:none;padding:0}tr{break-inside:avoid}h2{break-after:avoid}.table{overflow:visible}}
"""


def esc(value) -> str:
    """Every value that came from another system goes through here."""
    return html.escape("" if value is None else str(value), quote=True)


def _font(name: str, file: str, weight: int) -> str:
    data = base64.b64encode((ASSETS / "fonts" / file).read_bytes()).decode()
    return (
        f'@font-face{{font-family:"{name}";font-weight:{weight};font-display:swap;'
        f"src:url(data:font/woff2;base64,{data}) format('woff2')}}"
    )


def fonts_css() -> str:
    return (
        _font("Red Hat Display", "RedHatDisplay-Bold.woff2", 700)
        + _font("Red Hat Text", "RedHatText-Regular.woff2", 400)
        + _font("Red Hat Text", "RedHatText-Medium.woff2", 600)
    )


def document(title: str, body: str, lang: str = "en", extra_css: str = "") -> str:
    """A self-contained page: one file, no network. `body` is trusted HTML; escape values with esc()."""
    return (
        f'<!DOCTYPE html>\n<html lang="{esc(lang)}"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{esc(title)}</title><style>{fonts_css()}{CSS}{extra_css}</style></head>"
        f"<body><main>{body}</main></body></html>\n"
    )
