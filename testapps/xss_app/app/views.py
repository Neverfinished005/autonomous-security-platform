"""Greeting page. DELIBERATELY VULNERABLE (CWE-79) - test target only, never deploy."""


def render_greeting(name: str) -> str:
    return "<p>Hello " + name + "</p>"


def render_page(name: str) -> str:
    return "<html><body>" + render_greeting(name) + "</body></html>"
