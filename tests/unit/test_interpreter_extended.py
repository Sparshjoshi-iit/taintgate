"""Interpreter expansion: bounded for/while loops and simple def (fail-closed)."""

from __future__ import annotations

import pytest

from taintgate.codemode import Interpreter, InterpreterError
from taintgate.provenance import Trust


def test_for_loop_sum():
    r = Interpreter().run("total = 0\nfor x in [1, 2, 3]:\n    total = total + x\ntotal\n")
    assert r.final.value == 6 and r.final.label.trust is Trust.TRUSTED


def test_while_loop():
    r = Interpreter().run("n = 0\nwhile n < 3:\n    n = n + 1\nn\n")
    assert r.final.value == 3


def test_function_definition_and_call():
    r = Interpreter().run("def add(a, b):\n    return a + b\nadd(2, 3)\n")
    assert r.final.value == 5


def test_function_propagates_taint():
    r = Interpreter().run("def f(x):\n    return x + 1\nf(untrusted(5))\n")
    assert r.final.label.trust is Trust.UNTRUSTED


def test_while_iteration_limit_fails_closed():
    with pytest.raises(InterpreterError):
        Interpreter().run("n = 0\nwhile True:\n    n = n + 1\n")


def test_for_target_must_be_simple_name():
    with pytest.raises(InterpreterError):
        Interpreter().run("for x[0] in [1]:\n    pass\n")
