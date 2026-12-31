"""Python 소스 점검. ast로 구문만 분석하며 대상 코드를 import 하거나 실행하지 않는다."""

from __future__ import annotations

import ast
import re
import warnings

from .sqlparts import HOLE, only_binds_values

# (규칙, 심각도, 제목, 해결, CWE)
RULES = {
    "eval": ("high", "eval/exec에 변하는 값 전달", "ast.literal_eval이나 명시적 분기로 바꾸세요.", "CWE-95"),
    "shell": ("high", "셸 명령에 변하는 값 전달", "shell=True 없이 인자를 리스트로 넘기세요.", "CWE-78"),
    "sql": ("high", "문자열 조립으로 만든 SQL", "값은 execute()의 매개변수로 넘기세요.", "CWE-89"),
    "sql-bound": ("medium", "SQL 일부를 변수로 조립 (값은 자리표시자로 전달)", "끼워 넣는 열·표 이름이 정해진 목록에서만 오는지 확인하세요.", "CWE-89"),
    "pickle": ("medium", "pickle/marshal 역직렬화", "외부 입력이라면 JSON 등 안전한 형식을 쓰세요.", "CWE-502"),
    "yaml": ("high", "안전하지 않은 yaml.load", "yaml.safe_load를 쓰세요.", "CWE-502"),
    "tls": ("high", "TLS 인증서 검증 끔", "verify=False를 제거하세요.", "CWE-295"),
    "debug": ("medium", "디버그 모드 켜짐", "운영 환경에서는 디버그를 끄세요.", "CWE-489"),
    "hosts": ("medium", "ALLOWED_HOSTS가 모든 호스트 허용", "실제 도메인만 적으세요.", "CWE-644"),
    "template": ("high", "변하는 문자열을 템플릿으로 렌더링", "고정 템플릿에 값을 변수로 넘기세요.", "CWE-1336"),
    "jwt": ("high", "JWT 서명 검증 끔", "서명을 검증하고 algorithms를 고정하세요.", "CWE-347"),
    "hash": ("low", "MD5/SHA-1 사용", "비밀번호는 argon2/bcrypt, 무결성은 SHA-256을 쓰세요.", "CWE-328"),
    "mktemp": ("low", "tempfile.mktemp 사용", "NamedTemporaryFile이나 mkstemp를 쓰세요.", "CWE-377"),
}


def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return "?." + ".".join(reversed(parts))


def _constant(node: ast.AST) -> bool:
    """값이 코드에 고정되어 있으면 True."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(_constant(e) for e in node.elts)
    if isinstance(node, ast.BinOp):
        return _constant(node.left) and _constant(node.right)
    return isinstance(node, ast.JoinedStr) and not any(isinstance(v, ast.FormattedValue) for v in node.values)


def _built_string(node: ast.AST) -> bool:
    """f-string, +, %, .format() 으로 조립한 문자열인지."""
    if isinstance(node, ast.JoinedStr):
        return not _constant(node)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not _constant(node) and any(
            isinstance(n, ast.JoinedStr) or (isinstance(n, ast.Constant) and isinstance(n.value, str))
            for n in ast.walk(node)
        )
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"


def _sql_parts(node: ast.AST) -> list:
    """조립한 문자열을 고정 부분과 끼워 넣은 부분으로 나눈다."""
    if isinstance(node, ast.Constant):
        return [str(node.value)]
    if isinstance(node, ast.JoinedStr):
        return [p for v in node.values for p in _sql_parts(v)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _sql_parts(node.left) + _sql_parts(node.right)
    pattern, values = None, []
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        pattern, template = r"%(?:\(\w+\))?[a-z]", node.left
        values = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        pattern, template, values = r"\{[^{}]*\}", node.func.value, node.args
    if pattern and isinstance(template, ast.Constant) and isinstance(template.value, str):
        texts = re.split(pattern, template.value)
        out = [texts[0]]
        for i, text in enumerate(texts[1:]):
            out += [(HOLE, ast.unparse(values[i]) if i < len(values) else ""), text]
        return out
    return [(HOLE, ast.unparse(node.value if isinstance(node, ast.FormattedValue) else node))]


def _sql_rule(node: ast.AST) -> str:
    return "sql-bound" if only_binds_values(_sql_parts(node)) else "sql"


def _is(node: ast.AST | None, value) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


class _Visitor(ast.NodeVisitor):
    def __init__(self):
        self.hits: list[tuple[str, int]] = []
        self.aliases: dict[str, str] = {}
        self.sql_vars: list[dict[str, str]] = [{}]

    def hit(self, rule: str, node: ast.AST) -> None:
        self.hits.append((rule, node.lineno))

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            if a.asname:
                self.aliases[a.asname] = a.name

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for a in node.names:
            self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def _scope(self, node) -> None:
        self.sql_vars.append({})
        self.generic_visit(node)
        self.sql_vars.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = _scope

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                if _built_string(node.value):
                    self.sql_vars[-1][target.id] = _sql_rule(node.value)
                else:
                    self.sql_vars[-1].pop(target.id, None)
                if target.id == "DEBUG" and _is(node.value, True):
                    self.hit("debug", node)
                if target.id == "ALLOWED_HOSTS" and isinstance(node.value, (ast.List, ast.Tuple)):
                    if any(isinstance(e, ast.Constant) and e.value == "*" for e in node.value.elts):
                        self.hit("hosts", node)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        head, _, tail = name.partition(".")
        if head in self.aliases:
            name = self.aliases[head] + (f".{tail}" if tail else "")
        last = name.rpartition(".")[2]
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        arg = node.args[0] if node.args else None

        if name in ("eval", "exec", "builtins.eval", "builtins.exec") and arg is not None and not _constant(arg):
            self.hit("eval", node)
        elif name in ("os.system", "os.popen") and arg is not None and not _constant(arg):
            self.hit("shell", node)
        elif name.startswith("subprocess.") and _is(kw.get("shell"), True):
            command = arg if arg is not None else kw.get("args")
            if command is not None and not _constant(command):
                self.hit("shell", node)
        elif name in ("pickle.load", "pickle.loads", "cPickle.loads", "marshal.loads", "dill.loads", "dill.load"):
            if arg is not None and not _constant(arg):
                self.hit("pickle", node)
        elif name in ("yaml.load", "yaml.load_all", "yaml.unsafe_load", "yaml.full_load"):
            loader = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            if name == "yaml.unsafe_load" or (
                name.startswith("yaml.load")
                and (loader is None or "Safe" not in _dotted(loader) and "Base" not in _dotted(loader))
            ):
                self.hit("yaml", node)
        elif name in ("flask.render_template_string", "jinja2.Template") and arg is not None and not _constant(arg):
            self.hit("template", node)
        elif name in ("hashlib.md5", "hashlib.sha1") and not _is(kw.get("usedforsecurity"), False):
            self.hit("hash", node)
        elif name == "tempfile.mktemp":
            self.hit("mktemp", node)
        elif name == "jwt.decode" and isinstance(kw.get("options"), ast.Dict):
            for key, value in zip(kw["options"].keys, kw["options"].values):
                if isinstance(key, ast.Constant) and key.value == "verify_signature" and _is(value, False):
                    self.hit("jwt", node)

        if last in ("execute", "executemany", "executescript", "raw", "text") and arg is not None:
            rule = _sql_rule(arg) if _built_string(arg) else None
            if isinstance(arg, ast.Name):
                rule = next((scope[arg.id] for scope in reversed(self.sql_vars) if arg.id in scope), None)
            sql_call = last.startswith("execute") or name == "sqlalchemy.text" or name.endswith(".objects.raw")
            if sql_call and rule:
                self.hit(rule, node)
        if _is(kw.get("verify"), False) and name.partition(".")[0] in ("requests", "httpx", "?", "session", "client"):
            self.hit("tls", node)
        if name == "ssl._create_unverified_context":
            self.hit("tls", node)
        if last == "run" and _is(kw.get("debug"), True):
            self.hit("debug", node)
        self.generic_visit(node)


def scan(text: str) -> list[tuple[str, int]]:
    """[(규칙, 줄 번호)]. 문법 오류면 SyntaxError/ValueError가 올라간다."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(text)
    visitor = _Visitor()
    visitor.visit(tree)
    return visitor.hits
