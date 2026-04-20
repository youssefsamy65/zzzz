"""
utils.py — Utility helpers
===========================
PURPOSE: Demo file for security scanner testing.
Contains eval-related patterns and input handling edge cases.

IMPORTANT: All "vulnerable" patterns are clearly labeled, non-functional,
or deliberately sandboxed. Nothing here can be realistically exploited.
"""

import ast
import json
import subprocess
from typing import Any

# =============================================================================
# TRUE POSITIVE — Simulated Command Injection
# Scanner should flag: user-controlled input passed to shell execution
# NOTE: The subprocess call is intentionally commented out and non-functional.
# =============================================================================

def SIMULATED_COMMAND_INJECTION_ping(host: str) -> str:
    """
    Expected: True Positive
    Explanation: Passing unsanitized user input to shell=True is the classic
                 OS command injection pattern. A scanner should flag
                 shell=True combined with an f-string or concatenation.
    THIS IS NON-FUNCTIONAL — the actual call is commented out. Demo only.
    """
    # SIMULATED_COMMAND_INJECTION
    cmd = f"ping -c 1 {host}"  # noqa: S603, S607
    # result = subprocess.run(cmd, shell=True, capture_output=True)  # UNSAFE — demo only
    return f"[DEMO] Would have run: {cmd}"


def safe_ping(host: str) -> str:
    """
    Expected: True Negative (no flag)
    Explanation: Uses a list of arguments (no shell=True), and validates the
                 host against a strict allowlist before execution.
                 This is the secure pattern.
    """
    allowed_hosts = {"localhost", "127.0.0.1", "internal.example.com"}
    if host not in allowed_hosts:
        raise ValueError(f"Host '{host}' is not in the allowlist.")
    result = subprocess.run(  # noqa: S603
        ["ping", "-c", "1", host],
        capture_output=True,
        text=True,
        timeout=5,
    )
    return result.stdout


# =============================================================================
# FALSE POSITIVE — eval() that is actually safe and controlled
# Scanner will almost certainly flag: use of eval()
# =============================================================================

# Strict allowlist of safe mathematical expressions
_SAFE_MATH_NODES = frozenset({
    "Expression", "BinOp", "UnaryOp", "Constant", "Num",
    "Add", "Sub", "Mult", "Div", "Pow", "USub", "UAdd", "Mod",
})


def safe_eval_math_expression(expression: str) -> float:
    """
    Expected: False Positive
    Explanation: This uses eval() but ONLY after parsing the expression into
                 an AST and whitelisting every allowed node type. Arbitrary
                 code cannot execute — any node not in _SAFE_MATH_NODES raises
                 a ValueError before eval() is called.
                 A good scanner flags this; a human reviewer clears it.
    """
    try:
        tree = ast.parse(expression, mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"Invalid expression: {expression!r}") from exc

    for node in ast.walk(tree):
        node_type = type(node).__name__
        if node_type not in _SAFE_MATH_NODES:
            raise ValueError(
                f"Unsafe node '{node_type}' in expression. "
                "Only arithmetic operations are allowed."
            )

    # Safe to eval: compute the expression by walking the AST instead of using eval/compile.
    # This avoids execution of arbitrary code while still allowing arithmetic expressions.
    def _eval(node):
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.BinOp):
            left = _eval(node.left)
            right = _eval(node.right)
            op = node.op
            if isinstance(op, ast.Add):
                return left + right
            if isinstance(op, ast.Sub):
                return left - right
            if isinstance(op, ast.Mult):
                return left * right
            if isinstance(op, ast.Div):
                return left / right
            if isinstance(op, ast.Pow):
                return left ** right
            if isinstance(op, ast.Mod):
                return left % right
            raise ValueError(f"Unsupported binary operator: {type(op).__name__}")
        if isinstance(node, ast.UnaryOp):
            operand = _eval(node.operand)
            if isinstance(node.op, ast.USub):
                return -operand
            if isinstance(node.op, ast.UAdd):
                return +operand
            raise ValueError(f"Unsupported unary operator: {type(node.op).__name__}")
        if isinstance(node, ast.Constant):
            if isinstance(node.value, (int, float)):
                return node.value
            raise ValueError("Only numeric constants are allowed")
        # Support older ast.Num nodes for compatibility
        if isinstance(node, ast.Num):
            return node.n
        raise ValueError(f"Unsupported AST node: {type(node).__name__}")

    result = _eval(tree)
    # Ensure we return a float for numeric results
    return float(result)


# =============================================================================
# TRUE POSITIVE — Insecure Deserialization
# Scanner should flag: pickle.loads() on untrusted data
# NOTE: The actual import and call are inside a clearly labeled dead-code block.
# =============================================================================

def SIMULATED_INSECURE_DESERIALIZATION(raw_bytes: bytes) -> Any:
    """
    Expected: True Positive
    Explanation: pickle.loads() on user-supplied bytes can execute arbitrary
                 Python code during deserialization. A scanner should flag any
                 use of pickle with data that could be attacker-controlled.
    THIS IS NON-FUNCTIONAL — pickle is never imported at module level.
    """
    # SIMULATED_INSECURE_DESERIALIZATION
    # import pickle              ← not imported at module level on purpose
    # return pickle.loads(raw_bytes)  ← flagged pattern; commented out for safety

    # Safe alternative shown inline:
    return json.loads(raw_bytes.decode("utf-8"))  # JSON is safe here


# =============================================================================
# FALSE POSITIVE — "exec" in a variable name, not the exec() builtin
# Scanner might flag: the string "exec" appearing in code
# =============================================================================

class QueryExecutor:
    """
    Expected: False Positive
    Explanation: The word "exec" appears in the class name and method names,
                 but this class does NOT call the exec() builtin. It wraps
                 a parameterised database query helper.
                 Scanners that grep for the literal string "exec" will false-flag
                 this class — human review resolves it immediately.
    """

    def __init__(self, connection_string: str) -> None:
        self.connection_string = connection_string
        self._query_log: list[str] = []

    def exec_query(self, template: str, params: tuple) -> dict:
        """Run a parameterised query — no raw string interpolation."""
        self._query_log.append(f"EXEC: {template!r} with {params!r}")
        # In real code: return self._db.execute(template, params).fetchall()
        return {"template": template, "params": params, "rows": []}

    def exec_batch(self, items: list[tuple]) -> list[dict]:
        """Batch execution — still parameterised."""
        return [self.exec_query("INSERT INTO log VALUES (?)", item) for item in items]
