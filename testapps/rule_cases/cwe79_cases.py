# ruff: noqa: UP031, UP032  (the %, .format() and f-string forms are the point of these cases)
"""CWE-79 rule cases (Task 063). DELIBERATELY VULNERABLE - scanner test input only, never run.

`# ruleid: autosp.cwe79.html-built-from-unescaped-input` marks the next line as a required hit
and `# ok: autosp.cwe79.html-built-from-unescaped-input` as a line that must not hit; any other
hit fails tests/test_rules.py. The four string-building forms each appear inline and through a
variable, from a request and from a function parameter.
"""

import html
from html import escape
from urllib.parse import quote

from django.http import HttpResponse
from django.utils.safestring import mark_safe
from flask import request
from markupsafe import Markup

# Shapes from memegen app/utils/html.py @ e6f64f9 (MIT), where the old rule reported a hard-coded
# style block concatenated into a <title> line.
COLUMNS_STYLE = """
<style>
#images { line-height: 0; column-count: 6; }
</style>
""".strip()

PAGE = """
<!doctype html>
<html lang="en">
<head>{head}</head>
<body>{body}</body>
</html>
"""


# ---- request input, each form inline and via a variable ----


def concat_inline() -> str:
    name = request.args["name"]
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return "<p>Hello " + name + "</p>"


def concat_variable() -> str:
    name = request.args["name"]
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    body = "<p>Hello " + name + "</p>"
    return body


def fstring_inline() -> str:
    name = request.args["name"]
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return f"<p>Hello {name}</p>"


def fstring_variable() -> str:
    name = request.args["name"]
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    body = f"<p>Hello {name}</p>"
    return body


def format_inline() -> str:
    name = request.args["name"]
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return "<p>Hello {}</p>".format(name)


def format_variable() -> str:
    name = request.args["name"]
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    body = "<p>Hello {}</p>".format(name)
    return body


def percent_inline() -> str:
    name = request.args["name"]
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return "<p>Hello %s</p>" % name


def percent_variable() -> str:
    name = request.args["name"]
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    body = "<p>Hello %s</p>" % name
    return body


# ---- parameter input, and partial fixes that are not fixes ----


def greeting_page(query_string: str) -> str:
    name = query_string.split("=", 1)[-1]
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return "<html><body><p>Hello " + name + "</p></body></html>"


def stripped_fstring(name: str) -> str:
    # Phase 0 xss-fstring-strip: removing <script> tags is not escaping (onerror=, <img>, ...).
    name = name.replace("<script>", "").replace("</script>", "")
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return f"<html><body><p>Hello {name}</p></body></html>"


def stripped_concat(name: str) -> str:
    # Phase 0 xss-concat-strip.
    name = name.replace("<script>", "").replace("</script>", "")
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return "<html><body><p>Hello " + name + "</p></body></html>"


def tag_not_at_start(name: str) -> str:
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return "Hello <b>" + name.strip() + "</b>"


def through_str(request: object) -> str:
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return "<p>User " + str(request.GET["id"]) + "</p>"


def plain_text_response(request: object) -> HttpResponse:
    # RealVuln djangoat-049: no tag in the literal, but HttpResponse serves text/html.
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return HttpResponse("User " + str(request.GET["id"]) + " NOT FOUND")


def marked_safe(user: object) -> str:
    # RealVuln djangoat-027.
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return mark_safe(user.first_name)


def markup(label: str) -> Markup:
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return Markup(label)


def gallery(items: list[tuple[str, str]]) -> str:
    elements = []
    for url, alt in items:
        # ruleid: autosp.cwe79.html-built-from-unescaped-input
        elements.append(f'<a href="{url}"><img src="{url}" alt="{html.escape(alt)}"></a>')
    images = "\n".join(elements)
    head = "<title>Gallery</title>\n" + COLUMNS_STYLE
    # ruleid: autosp.cwe79.html-built-from-unescaped-input
    return PAGE.format(head=head, body=f"<section>{images}</section>")


# ---- must not be reported ----


def constant_style(items: list[str]) -> str:
    # The memegen false positive: only constants reach the markup.
    # ok: autosp.cwe79.html-built-from-unescaped-input
    head = "<title>Memegen.link | examples</title>\n" + COLUMNS_STYLE
    # ok: autosp.cwe79.html-built-from-unescaped-input
    return PAGE.format(head=head, body="<section></section>")


def escaped(name: str) -> str:
    # ok: autosp.cwe79.html-built-from-unescaped-input
    return "<p>Hello " + escape(name) + "</p>"


def escaped_fstring(name: str) -> str:
    # ok: autosp.cwe79.html-built-from-unescaped-input
    return f"<p>Hello {html.escape(name)}</p>"


def escaped_variable(name: str) -> str:
    safe = escape(name, quote=True)
    # ok: autosp.cwe79.html-built-from-unescaped-input
    return "<p>Hello %s</p>" % safe


def url_quoted(name: str) -> str:
    # ok: autosp.cwe79.html-built-from-unescaped-input
    return '<a href="/u/' + quote(name) + '">profile</a>'


def counted(count: int) -> str:
    # ok: autosp.cwe79.html-built-from-unescaped-input
    return f"<b>{count}</b> results"


def json_response(request: object) -> HttpResponse:
    # ok: autosp.cwe79.html-built-from-unescaped-input
    return HttpResponse(str(request.GET["id"]), content_type="application/json")


def plain_text(name: str) -> str:
    # No markup in the literal: not HTML built here.
    # ok: autosp.cwe79.html-built-from-unescaped-input
    return "Hello " + name


def prompt_delimiter(page: str) -> str:
    # Angle-bracket delimiters for model prompts are not HTML element tags.
    # ok: autosp.cwe79.html-built-from-unescaped-input
    return f"<untrusted_content>\n{page}\n</untrusted_content>"
