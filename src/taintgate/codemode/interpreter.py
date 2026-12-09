"""CaMeL-style per-value taint interpreter (C-9), restricted and deterministic.

This is a *restricted* interpreter: it parses source with ``ast.parse`` (syntax tree
only — never ``eval``/``exec``) and evaluates a small, explicit whitelist of node
types. Every scalar value carries a :class:`~taintgate.provenance.Label`; containers
hold per-element labels so ``extract_arg_provenance`` recovers argument-level
provenance. Trust can only be *lowered* (``untrusted``/``tainted`` builtins); there
is no upgrade path, so untrusted values cannot launder into trusted ones.

A ``tool(name, args)`` call does **not** execute anything: it emits a pending
tool-call envelope (with per-value provenance) that the host routes through the RPC
codec and the canonical gateway. Unsupported syntax, malformed programs, name
errors and type errors all raise :class:`InterpreterError` (fail closed).

This is not full CaMeL equivalence (CaMeL is a whole-Python data-flow analyzer);
it is a genuine restricted interpreter with per-value provenance.
"""

from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import dataclass, field

from taintgate.provenance import Label, Labeled, ProvenanceMap, Trust, extract_arg_provenance, join

__all__ = [
    "InterpreterError",
    "PendingToolCall",
    "InterpreterResult",
    "Interpreter",
    "InterpreterRunner",
]

# Explicitly supported syntax. Anything else fails closed.
_ALLOWED_NODES = frozenset({
    ast.Module, ast.Expr, ast.Assign, ast.AugAssign, ast.Constant, ast.Name,
    ast.Load, ast.Store, ast.BinOp, ast.BoolOp, ast.Compare, ast.UnaryOp,
    ast.If, ast.IfExp, ast.List, ast.Tuple, ast.Dict, ast.Set, ast.Subscript,
    ast.Index, ast.Slice, ast.Call, ast.keyword,
    ast.For, ast.While, ast.FunctionDef, ast.Return,
})
_ALLOWED_BINOPS = frozenset({ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod})
_ALLOWED_BOOLOPS = frozenset({ast.And, ast.Or})
_ALLOWED_CMPOPS = frozenset({ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn})
_ALLOWED_UNARYOPS = frozenset({ast.Not, ast.USub, ast.UAdd})
_PURE_BUILTINS = frozenset({"len", "str", "int", "float", "abs", "min", "max", "range"})
_TAG_BUILTINS = frozenset({"untrusted", "tainted"})
_MAX_ITERATIONS = 10_000


class InterpreterError(RuntimeError):
    """Raised for unsupported syntax, malformed programs, or provenance ambiguity."""


@dataclass(frozen=True, slots=True)
class PendingToolCall:
    tool: str
    args: Mapping[str, object]
    provenance: ProvenanceMap


@dataclass(frozen=True, slots=True)
class InterpreterResult:
    calls: tuple[PendingToolCall, ...] = ()
    final: Labeled | None = None


def _unwrap(value):
    """Strip labels to a plain JSON-safe value (recursively)."""
    if isinstance(value, Labeled):
        return value.value
    if isinstance(value, list):
        return [_unwrap(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_unwrap(v) for v in value)
    if isinstance(value, dict):
        return {_unwrap(k): _unwrap(v) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return {_unwrap(v) for v in value}
    return value


def _label_of_value(value) -> Label:
    """Conservative join of the labels in a value."""
    if isinstance(value, Labeled):
        return value.label
    if isinstance(value, (list, tuple, set, frozenset)):
        result = Label.trusted()
        for v in value:
            result = result.join(_label_of_value(v))
        return result
    if isinstance(value, dict):
        result = Label.trusted()
        for k, v in value.items():
            result = result.join(_label_of_value(k)).join(_label_of_value(v))
        return result
    return Label.trusted()


def _relabel(value, label: Label):
    """Downgrade every leaf to ``label`` (only lowers trust; used by tag builtins)."""
    if isinstance(value, Labeled):
        return Labeled(label, value.value)
    if isinstance(value, list):
        return [_relabel(v, label) for v in value]
    if isinstance(value, tuple):
        return tuple(_relabel(v, label) for v in value)
    if isinstance(value, dict):
        return {_relabel(k, label): _relabel(v, label) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return {_relabel(v, label) for v in value}
    return Labeled(label, value)


def _binop(op, a, b):
    if isinstance(op, ast.Add):
        return a + b
    if isinstance(op, ast.Sub):
        return a - b
    if isinstance(op, ast.Mult):
        return a * b
    if isinstance(op, ast.Div):
        return a / b
    if isinstance(op, ast.FloorDiv):
        return a // b
    if isinstance(op, ast.Mod):
        return a % b
    raise InterpreterError(f"unsupported binary op: {type(op).__name__}")


def _cmp(op, a, b) -> bool:
    if isinstance(op, ast.Eq):
        return a == b
    if isinstance(op, ast.NotEq):
        return a != b
    if isinstance(op, ast.Lt):
        return a < b
    if isinstance(op, ast.LtE):
        return a <= b
    if isinstance(op, ast.Gt):
        return a > b
    if isinstance(op, ast.GtE):
        return a >= b
    if isinstance(op, ast.In):
        return a in b
    if isinstance(op, ast.NotIn):
        return a not in b
    raise InterpreterError(f"unsupported comparison: {type(op).__name__}")


class Interpreter:
    """Deterministic, whitelisted evaluator with per-value provenance."""

    def __init__(self) -> None:
        self._calls: list[PendingToolCall] = []

    def run(self, source: str) -> InterpreterResult:
        if not isinstance(source, str) or not source.strip():
            raise InterpreterError("source must be a non-empty str")
        self._calls = []
        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            raise InterpreterError(f"malformed program: {exc}") from exc

        env: dict[str, object] = {}
        final: Labeled | None = None
        for stmt in tree.body:
            result = self._eval(stmt, env)
            if isinstance(result, Labeled):
                final = result
        return InterpreterResult(calls=tuple(self._calls), final=final)

    # -- evaluation ---------------------------------------------------------
    def _eval(self, node, env):
        if type(node) not in _ALLOWED_NODES:
            raise InterpreterError(f"unsupported syntax: {type(node).__name__}")

        if isinstance(node, ast.Module):
            last = None
            for stmt in node.body:
                last = self._eval(stmt, env)
            return last

        if isinstance(node, ast.Expr):
            return self._eval(node.value, env)

        if isinstance(node, ast.Assign):
            value = self._eval(node.value, env)
            for target in node.targets:
                if not isinstance(target, ast.Name):
                    raise InterpreterError("only simple name assignment is supported")
                env[target.id] = value
            return value

        if isinstance(node, ast.AugAssign):
            if not isinstance(node.target, ast.Name):
                raise InterpreterError("only simple name augmented assignment is supported")
            current = env.get(node.target.id)
            if current is None:
                raise InterpreterError(f"name {node.target.id!r} is not defined")
            rhs = self._eval(node.value, env)
            label = _label_of_value(current).join(_label_of_value(rhs))
            result = _binop(node.op, _unwrap(current), _unwrap(rhs))
            env[node.target.id] = Labeled(label, result)
            return env[node.target.id]

        if isinstance(node, ast.Constant):
            if node.value is None or isinstance(node.value, (bool, int, float, str)):
                return Labeled(Label.trusted(), node.value)
            raise InterpreterError(f"unsupported constant type: {type(node.value).__name__}")

        if isinstance(node, ast.Name):
            if node.id not in env:
                raise InterpreterError(f"undefined name: {node.id!r}")
            return env[node.id]

        if isinstance(node, ast.BinOp):
            left = self._eval(node.left, env)
            right = self._eval(node.right, env)
            label = _label_of_value(left).join(_label_of_value(right))
            return Labeled(label, _binop(node.op, _unwrap(left), _unwrap(right)))

        if isinstance(node, ast.BoolOp):
            label = Label.trusted()
            for value in node.values:
                label = label.join(_label_of_value(self._eval(value, env)))
            acc = _unwrap(self._eval(node.values[0], env))
            for value in node.values[1:]:
                v = _unwrap(self._eval(value, env))
                if isinstance(node.op, ast.And):
                    acc = acc and v
                elif isinstance(node.op, ast.Or):
                    acc = acc or v
                else:
                    raise InterpreterError("unsupported boolean op")
            return Labeled(label, acc)

        if isinstance(node, ast.UnaryOp):
            operand = self._eval(node.operand, env)
            label = _label_of_value(operand)
            v = _unwrap(operand)
            if isinstance(node.op, ast.Not):
                return Labeled(label, not v)
            if isinstance(node.op, ast.USub):
                return Labeled(label, -v)
            if isinstance(node.op, ast.UAdd):
                return Labeled(label, +v)
            raise InterpreterError("unsupported unary op")

        if isinstance(node, ast.Compare):
            left = self._eval(node.left, env)
            label = _label_of_value(left)
            a = _unwrap(left)
            result = True
            for op, comparator in zip(node.ops, node.comparators):
                b = _unwrap(self._eval(comparator, env))
                label = label.join(_label_of_value(self._eval(comparator, env)))
                result = result and _cmp(op, a, b)
                a = b
            return Labeled(label, result)

        if isinstance(node, ast.If):
            if _unwrap(self._eval(node.test, env)):
                return self._eval_block(node.body, env)
            return self._eval_block(node.orelse, env)

        if isinstance(node, ast.IfExp):
            if _unwrap(self._eval(node.test, env)):
                return self._eval(node.body, env)
            return self._eval(node.orelse, env)

        if isinstance(node, ast.List):
            return [self._eval(elt, env) for elt in node.elts]

        if isinstance(node, ast.Tuple):
            return tuple(self._eval(elt, env) for elt in node.elts)

        if isinstance(node, ast.Set):
            return {self._eval(elt, env) for elt in node.elts}

        if isinstance(node, ast.Dict):
            return {
                _unwrap(self._eval(k, env)): self._eval(v, env)
                for k, v in zip(node.keys, node.values)
            }

        if isinstance(node, ast.Subscript):
            container = self._eval(node.value, env)
            if isinstance(node.slice, ast.Slice):
                lower = _unwrap(self._eval(node.slice.lower, env)) if node.slice.lower else None
                upper = _unwrap(self._eval(node.slice.upper, env)) if node.slice.upper else None
                return container[lower:upper]
            index = _unwrap(self._eval(node.slice, env))
            return container[index]

        if isinstance(node, ast.For):
            if not isinstance(node.target, ast.Name):
                raise InterpreterError("for loop target must be a simple name")
            iterable = self._eval(node.iter, env)
            if isinstance(iterable, Labeled):
                iterable = iterable.value
            if not isinstance(iterable, (list, tuple, range, set, frozenset)):
                raise InterpreterError("for loop iterable must be a list/tuple/range/set")
            result = None
            for i, item in enumerate(iterable):
                if i >= _MAX_ITERATIONS:
                    raise InterpreterError("for loop iteration limit exceeded")
                if isinstance(iterable, (list, tuple)):
                    env[node.target.id] = item
                else:
                    env[node.target.id] = Labeled(Label.trusted(), item)
                result = self._eval_block(node.body, env)
            return result

        if isinstance(node, ast.While):
            result = None
            for i in range(_MAX_ITERATIONS):
                if not _unwrap(self._eval(node.test, env)):
                    return result
                result = self._eval_block(node.body, env)
            raise InterpreterError("while loop iteration limit exceeded")

        if isinstance(node, ast.Return):
            return self._eval(node.value, env) if node.value is not None else Labeled(Label.trusted(), None)

        if isinstance(node, ast.FunctionDef):
            params = [a.arg for a in node.args.args]
            body = node.body

            def make_fn(params, body):
                def fn(*args):
                    if len(args) != len(params):
                        raise InterpreterError(f"{node.name}() expects {len(params)} args, got {len(args)}")
                    local = dict(env)
                    for p, a in zip(params, args):
                        local[p] = a
                    result = Labeled(Label.trusted(), None)
                    for stmt in body:
                        if isinstance(stmt, ast.Return):
                            return self._eval(stmt.value, local) if stmt.value is not None else Labeled(Label.trusted(), None)
                        result = self._eval(stmt, local)
                    return result
                return fn

            env[node.name] = make_fn(params, body)
            return Labeled(Label.trusted(), None)

        if isinstance(node, ast.Call):
            return self._eval_call(node, env)

        if isinstance(node, ast.keyword):
            return self._eval(node.value, env)

        raise InterpreterError(f"unsupported node: {type(node).__name__}")

    def _eval_block(self, body, env):
        last = None
        for stmt in body:
            last = self._eval(stmt, env)
        return last

    def _eval_call(self, node, env):
        if not isinstance(node.func, ast.Name):
            raise InterpreterError("only named function calls are supported")
        name = node.func.id

        if name == "tool":
            return self._eval_tool(node, env)

        if name in _TAG_BUILTINS:
            if len(node.args) != 1 or node.keywords:
                raise InterpreterError(f"{name}() takes one positional argument")
            value = self._eval(node.args[0], env)
            trust = Trust.UNTRUSTED if name == "untrusted" else Trust.TAINTED
            return _relabel(value, Label(trust))

        if name in _PURE_BUILTINS:
            args = [self._eval(a, env) for a in node.args]
            label = Label.trusted()
            for a in args:
                label = label.join(_label_of_value(a))
            raw = [_unwrap(a) for a in args]
            return Labeled(label, self._apply_builtin(name, raw))

        # user-defined function (defined via `def`)
        candidate = env.get(name)
        if callable(candidate) and name not in _PURE_BUILTINS and name not in _TAG_BUILTINS and name != "tool":
            args = [self._eval(a, env) for a in node.args]
            return candidate(*args)

        raise InterpreterError(f"unsupported function: {name!r}")

    def _eval_tool(self, node, env):
        if len(node.args) != 2 or node.keywords:
            raise InterpreterError("tool() expects tool(name, args)")
        name_value = self._eval(node.args[0], env)
        args_value = self._eval(node.args[1], env)
        if not isinstance(name_value, Labeled) or not isinstance(name_value.value, str):
            raise InterpreterError("tool name must be a string")
        if not isinstance(args_value, dict):
            raise InterpreterError("tool args must be a dict literal/expression")

        raw_args = _unwrap(args_value)
        provenance = extract_arg_provenance(args_value)
        self._calls.append(PendingToolCall(name_value.value, raw_args, provenance))
        # The tool is NOT executed here; its result is unknown until the host runs it.
        return Labeled(Label.trusted(), None)

    def _apply_builtin(self, name, args):
        if name == "len":
            return len(args[0])
        if name == "str":
            return str(args[0])
        if name == "int":
            return int(args[0])
        if name == "float":
            return float(args[0])
        if name == "abs":
            return abs(args[0])
        if name == "min":
            return min(args)
        if name == "max":
            return max(args)
        if name == "range":
            if len(args) == 1:
                return list(range(args[0]))
            if len(args) == 2:
                return list(range(args[0], args[1]))
            raise InterpreterError("range() supports 1 or 2 arguments")
        raise InterpreterError(f"unsupported builtin: {name!r}")


class InterpreterRunner:
    """Evaluate restricted source and execute its tool calls via the gateway."""

    def __init__(self, gateway, *, execution_level: bool = False) -> None:
        from taintgate.enforcement import Gateway

        if not isinstance(gateway, Gateway):
            raise TypeError("InterpreterRunner requires a Gateway")
        self._gateway = gateway
        self._execution_level = execution_level

    def run(self, source: str) -> tuple[InterpreterResult, list[dict]]:
        from taintgate.codemode import TaintMode, decode_request, encode_request
        from taintgate.enforcement import BoundaryViolation

        result = Interpreter().run(source)
        mode = TaintMode.EXECUTION_LEVEL if self._execution_level else TaintMode.PER_VALUE
        outcomes: list[dict] = []
        for call in result.calls:
            decoded = decode_request(
                encode_request(call.tool, call.args, provenance=call.provenance, mode=mode)
            )
            try:
                res = self._gateway.authorize_and_execute(
                    decoded.tool, decoded.args, provenance=decoded.provenance
                )
                outcomes.append({"tool": call.tool, "decision": "ALLOW", "value": res.value})
            except BoundaryViolation as exc:
                outcomes.append({"tool": call.tool, "decision": "DENY", "error": str(exc)})
        return result, outcomes
