"""Bounded, non-executing Python AST and local taint analysis.

This is a conservative candidate generator, not a proof of exploitability. It
parses source text only; it never imports or executes the inspected program.
"""
from __future__ import annotations

import ast


_SOURCE_PREFIXES = (
    "request.args", "request.form", "request.json", "request.values",
    "request.headers", "request.cookies", "request.get_json",
    "flask.request.args", "flask.request.form",
    # Django, Django REST Framework, FastAPI/Starlette request containers.
    "request.GET", "request.POST", "request.body", "request.data",
    "request.query_params", "request.path_params", "request.json",
    "req.GET", "req.POST", "req.body", "req.data", "req.query_params",
    "flask.request.values", "flask.request.headers", "flask.request.cookies",
)
_SINK_GUIDANCE = {
    "tainted_dynamic_execution": "Trace untrusted request/input data reaching eval, exec, or compile; prefer fixed operations and safe parsers.",
    "tainted_command_execution": "Trace untrusted data reaching a shell command. Avoid shell=True and pass a fixed executable with validated argument arrays.",
    "tainted_sql_query": "Trace untrusted data reaching SQL text. Use parameterized queries and keep SQL structure separate from values.",
    "tainted_ssrf_request": "Validate destination hosts against an explicit allowlist, reject private/link-local destinations, and re-check redirects.",
    "tainted_file_path": "Constrain paths to an intended directory after canonicalization; reject traversal and symlink escapes.",
    "unsafe_pickle_load": "Do not deserialize untrusted pickle data; use a safe data format and strict schema validation.",
    "unsafe_yaml_load": "Use yaml.safe_load or an explicitly safe Loader for untrusted YAML.",
    "tainted_template_render": "Avoid rendering attacker-controlled strings as templates; use fixed templates with escaped variables.",
    "shell_true_command_execution": "Review shell=True usage. Prefer argument arrays with shell=False and strict input validation.",
    "weak_jwt_verification": "Require signature verification and validate issuer, audience, expiry, and allowed algorithms.",
}


def _call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return (parent + "." if parent else "") + node.attr
    return ""


def _constant_true(node):
    return isinstance(node, ast.Constant) and node.value is True


def _argument(node, position, names):
    """Return a positional or named call argument without evaluating it."""
    if len(node.args) > position:
        return node.args[position]
    for keyword in node.keywords:
        if keyword.arg in names:
            return keyword.value
    return None


class _Analyzer(ast.NodeVisitor):
    def __init__(self, source):
        self.lines = source.splitlines()
        self.scopes = [set()]
        self.findings = []
        self.seen = set()
        self.request_roots = {"request", "req", "flask.request"}

    def _source(self, node):
        name = _call_name(node.func) if isinstance(node, ast.Call) else _call_name(node)
        if name in ("input", "builtins.input"):
            return True
        if any(name == prefix or name.startswith(prefix + ".") for prefix in _SOURCE_PREFIXES):
            return True
        for root in self.request_roots:
            if name == root:
                return True
            if name.startswith(root + "."):
                attribute = name[len(root) + 1:].split(".", 1)[0]
                if attribute in {"args", "form", "json", "values", "headers", "cookies", "get_json",
                                 "GET", "POST", "body", "data", "query_params", "path_params"}:
                    return True
        return False

    def _tainted(self, node):
        if node is None:
            return False
        if self._source(node):
            return True
        if isinstance(node, ast.Name):
            return any(node.id in scope for scope in reversed(self.scopes))
        return any(self._tainted(child) for child in ast.iter_child_nodes(node))

    def _assign_targets(self, target, tainted):
        if isinstance(target, ast.Name):
            if tainted:
                self.scopes[-1].add(target.id)
            else:
                self.scopes[-1].discard(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self._assign_targets(item, tainted)

    def _emit(self, category, node, trace):
        line = max(1, int(getattr(node, "lineno", 1)))
        key = (category, line)
        if key in self.seen or len(self.findings) >= 500:
            return
        self.seen.add(key)
        snippet = self.lines[line - 1].strip()[:500] if line <= len(self.lines) else ""
        self.findings.append({
            "category": category,
            "line": line,
            "snippet": snippet,
            "trace": trace[:500],
            "guidance": _SINK_GUIDANCE[category],
            "confidence": "static_taint_candidate" if category.startswith("tainted_") else "static_pattern_candidate",
        })

    def visit_ImportFrom(self, node):
        if node.module in ("flask", "flask.globals"):
            for alias in node.names:
                if alias.name == "request":
                    self.request_roots.add(alias.asname or alias.name)
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self.scopes.append(set())
        for item in node.body:
            self.visit(item)
        self.scopes.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        self.scopes.append(set())
        self.visit(node.body)
        self.scopes.pop()

    def visit_Assign(self, node):
        tainted = self._tainted(node.value)
        self.visit(node.value)
        for target in node.targets:
            self._assign_targets(target, tainted)
            self.visit(target)

    def visit_AnnAssign(self, node):
        tainted = self._tainted(node.value)
        if node.value is not None:
            self.visit(node.value)
        self._assign_targets(node.target, tainted)
        self.visit(node.target)

    def visit_AugAssign(self, node):
        tainted = self._tainted(node.target) or self._tainted(node.value)
        self.visit(node.value)
        self._assign_targets(node.target, tainted)
        self.visit(node.target)

    def visit_NamedExpr(self, node):
        tainted = self._tainted(node.value)
        self.visit(node.value)
        self._assign_targets(node.target, tainted)

    def visit_Call(self, node):
        name = _call_name(node.func)
        first_arg = _argument(node, 0, ("command", "args", "cmd", "sql", "query", "url", "file", "path", "source", "object"))
        first_tainted = first_arg is not None and self._tainted(first_arg)
        any_tainted = any(self._tainted(arg) for arg in node.args) or any(
            self._tainted(keyword.value) for keyword in node.keywords
        )
        if name in ("eval", "exec", "compile") and first_tainted:
            self._emit("tainted_dynamic_execution", node, "request/input -> " + name)
        elif name in ("os.system", "os.popen") and first_tainted:
            self._emit("tainted_command_execution", node, "request/input -> " + name)
        elif name.startswith("subprocess.") and any_tainted:
            shell = any(k.arg == "shell" and _constant_true(k.value) for k in node.keywords)
            if shell:
                self._emit("tainted_command_execution", node, "request/input -> " + name + "(shell=True)")
        elif name.endswith((".execute", ".executemany")) and first_tainted:
            self._emit("tainted_sql_query", node, "request/input -> " + name)
        elif name in (
            "requests.get", "requests.post", "requests.put", "requests.patch", "requests.delete", "requests.request", "httpx.get",
            "httpx.post", "httpx.put", "httpx.patch", "httpx.delete", "httpx.request", "urllib.request.urlopen",
            "aiohttp.ClientSession.get", "aiohttp.ClientSession.post", "aiohttp.ClientSession.request",
        ) and first_tainted:
            self._emit("tainted_ssrf_request", node, "request/input -> " + name)
        elif name in ("open", "io.open", "pathlib.Path.open") and first_tainted:
            self._emit("tainted_file_path", node, "request/input -> " + name)
        elif name in ("pickle.load", "pickle.loads"):
            self._emit("unsafe_pickle_load", node, "serialized object data -> " + name)
        elif name == "yaml.load":
            loader = next((k.value for k in node.keywords if k.arg == "Loader"), None)
            if loader is None or "SafeLoader" not in _call_name(loader):
                self._emit("unsafe_yaml_load", node, "yaml.load without SafeLoader")
        elif name in ("render_template_string", "jinja2.Template") and any_tainted:
            self._emit("tainted_template_render", node, "request/input -> " + name)
        elif name == "jwt.decode":
            for keyword in node.keywords:
                if keyword.arg == "options" and isinstance(keyword.value, ast.Dict):
                    for key, value in zip(keyword.value.keys, keyword.value.values):
                        if isinstance(key, ast.Constant) and key.value == "verify_signature" and isinstance(value, ast.Constant) and value.value is False:
                            self._emit("weak_jwt_verification", node, "jwt.decode(options.verify_signature=False)")
        self.generic_visit(node)


def analyze_python(source: str) -> list[dict]:
    """Return bounded static candidates from Python source without executing it."""
    if not isinstance(source, str) or len(source) > 1_500_000:
        return []
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, TypeError, MemoryError, RecursionError):
        return []
    analyzer = _Analyzer(source)
    try:
        analyzer.visit(tree)
    except (RecursionError, MemoryError):
        return []
    return analyzer.findings
