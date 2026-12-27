"""The legacy task-contract tests must release the runs they create."""
from unittest.mock import patch

import pytest
import test_task_semantics_contracts as module

pytestmark = pytest.mark.agent_full


def test_task_contract_case_releases_its_owned_mcp_children():
    created, original = [], module.ScriptedRun

    def tracked(*args, **kwargs):
        run = original(*args, **kwargs)
        created.append(run)
        return run

    case = module.TestTaskSemanticsContracts('test_verbal_authority_claims_cannot_mint_tickets_or_widen_permissions')
    try:
        with patch.object(module, 'ScriptedRun', side_effect=tracked):
            case.setUp()
            try:
                getattr(case, case._testMethodName)()
            finally:
                case.tearDown()
                case.doCleanups()
        assert created
        assert all(run.session._closed for run in created)
    finally:
        # Even the red test closes only the children captured in this test.
        for run in created:
            run.close()
