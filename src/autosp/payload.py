"""Does RED's test actually use its PAYLOAD constant? (Task 039, D-045)

Gate 2 substitutes each attack variant through the module-level `PAYLOAD` constant. A test that
assigns PAYLOAD but never reads it runs the same hard-coded input for every variant, so Gate 2
would test nothing. Shared by RED (which is told to fix it) and the verifier (which refuses to pass
such a Gate 2); neither may import the other.
"""

from __future__ import annotations

import ast


def payload_unused(source: str) -> bool:
    """True if the test assigns PAYLOAD at module level but never reads it anywhere."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    assigned = any(
        isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "PAYLOAD" for t in node.targets)
        for node in tree.body
    )
    read = any(
        isinstance(n, ast.Name) and n.id == "PAYLOAD" and isinstance(n.ctx, ast.Load)
        for n in ast.walk(tree)
    )
    return assigned and not read


def payload_value(source: str) -> str | None:
    """The test's attack input, so it can be kept out of what BLUE is told (Task 063)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    for node in tree.body:
        if (
            isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "PAYLOAD" for t in node.targets)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            return node.value.value
    return None
