"""Workspace-boundary regression tests for a shell command's ``cwd``.

``execute_command(command=..., cwd=...)`` runs the command in *cwd*, so a
relative path argument names a file under *cwd*, not under the workspace root.
The boundary check must therefore resolve relative arguments against *cwd* and
gate *cwd* itself.
"""

import os
import tempfile
from types import SimpleNamespace

import pytest

from praisonaiagents.permissions import (
    PermissionManager,
    PermissionRule,
    PermissionAction,
)


@pytest.fixture
def workspace():
    with tempfile.TemporaryDirectory() as root:
        real_root = os.path.realpath(root)
        os.makedirs(os.path.join(real_root, "sub"), exist_ok=True)
        yield real_root


@pytest.fixture
def manager(workspace):
    with tempfile.TemporaryDirectory() as tmp:
        mgr = PermissionManager(storage_dir=tmp, workspace_root=workspace)
        mgr.add_rule(
            PermissionRule(pattern="bash:*", action=PermissionAction.ALLOW, priority=1)
        )
        yield mgr


def _outside(workspace):
    return os.path.dirname(workspace)


class TestShellCwdBoundary:
    def test_relative_arg_is_resolved_against_cwd(self, manager, workspace):
        result = manager.check("bash:cat id_rsa", cwd=_outside(workspace))
        assert result.needs_approval

    def test_relative_arg_is_allowed_when_cwd_is_inside(self, manager, workspace):
        result = manager.check(
            "bash:cat notes.txt", cwd=os.path.join(workspace, "sub")
        )
        assert result.is_allowed

    def test_cwd_itself_is_gated(self, manager, workspace):
        result = manager.check("bash:ls", cwd=_outside(workspace))
        assert result.needs_approval

    def test_traversal_from_cwd_is_gated(self, manager, workspace):
        result = manager.check(
            "bash:cat ../../outside.txt", cwd=os.path.join(workspace, "sub")
        )
        assert result.needs_approval

    def test_external_cwd_denied(self, manager, workspace):
        manager.add_rule(
            PermissionRule(
                pattern="external_dir:*",
                action=PermissionAction.DENY,
                priority=100,
            )
        )
        assert manager.check("bash:cat id_rsa", cwd=_outside(workspace)).is_denied

    def test_no_cwd_keeps_existing_behaviour(self, manager):
        assert manager.check("bash:cat ./sub/file.txt").is_allowed


class TestExecuteCommandDenyGate:
    def test_cwd_outside_workspace_is_denied(self, manager, workspace):
        from praisonaiagents.agent.tool_execution import ToolExecutionMixin

        manager.add_rule(
            PermissionRule(
                pattern="external_dir:*",
                action=PermissionAction.DENY,
                priority=100,
            )
        )
        agent = SimpleNamespace(_permission_manager=manager, name="assistant")
        denial = ToolExecutionMixin._check_permission_manager_deny(
            agent,
            "execute_command",
            {"command": "cat id_rsa", "cwd": _outside(workspace)},
        )
        assert denial is not None
        assert denial.get("permission_denied")
