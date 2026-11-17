from __future__ import annotations

from tests.red_support import build_execution_env

"""T16 policy-admitted controlled HTTP execution."""


from pathlib import Path

import pytest

from schemas.common import HttpMethod
from schemas.red_team import RedPolicyUsage
from services.controlled_executor import (
    ControlledExecutionBlocked,
    TransportRequestError,
    TransportTimeoutError,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def execution_env(tmp_path: Path):
    return build_execution_env(tmp_path)


def test_admitted_operation_returns_actual_scoped_receipt(execution_env) -> None:
    dispatcher, request, transport = execution_env

    receipt = dispatcher.execute(
        request=request,
        usage=RedPolicyUsage(),
        attempt_number=1,
        run_id="run-xss-1",
    )

    assert receipt.operation_id == "op-xss"
    assert receipt.plan_version == "plan-1"
    assert receipt.test_id == "xss-reflection-001"
    assert receipt.method == "GET"
    assert receipt.target_fingerprint == request.scope.target_fingerprint
    assert receipt.status == "completed"
    assert receipt.error_class is None
    assert receipt.request_count == 2
    assert receipt.evidence_ids == ("xss-unescaped-reflection-observed",)
    assert len(transport.calls) == 2
    persisted = dispatcher.admission.journal.list_receipts(request.scope)
    assert len(persisted) == 1
    assert persisted[0].receipt_id == receipt.receipt_id
    assert persisted[0].test_id == receipt.test_id


@pytest.mark.parametrize(
    ("changes", "usage"),
    [
        ({"operation_id": "unknown"}, RedPolicyUsage()),
        ({"method": HttpMethod.POST}, RedPolicyUsage()),
        ({"url": "http://external.test/scenarios/xss/search"}, RedPolicyUsage()),
        ({}, RedPolicyUsage(http_requests=23)),
    ],
)
def test_denied_identity_method_target_or_budget_never_reaches_transport(
    execution_env,
    changes,
    usage,
) -> None:
    dispatcher, request, transport = execution_env

    with pytest.raises(ControlledExecutionBlocked):
        dispatcher.execute(
            request=request.model_copy(update=changes),
            usage=usage,
            attempt_number=1,
            run_id="run-xss-1",
        )

    assert transport.calls == []


def test_unapproved_vulnerability_class_never_reaches_transport(tmp_path: Path) -> None:
    dispatcher, request, transport = build_execution_env(
        tmp_path,
        allowed_classes={"sql_injection"},
    )

    with pytest.raises(ControlledExecutionBlocked):
        dispatcher.execute(
            request=request,
            usage=RedPolicyUsage(),
            attempt_number=1,
            run_id="run-xss-1",
        )

    assert transport.calls == []


@pytest.mark.parametrize(
    ("error", "expected_status", "expected_class"),
    [
        (TransportTimeoutError("timeout"), "timeout", "request-timeout"),
        (TransportRequestError("unavailable"), "failed", "transport-error"),
    ],
)
def test_transport_failures_return_bounded_error_receipts(
    execution_env,
    error,
    expected_status,
    expected_class,
) -> None:
    dispatcher, request, transport = execution_env

    def fail(**kwargs):
        transport.calls.append(kwargs)
        raise error

    transport.send = fail
    receipt = dispatcher.execute(
        request=request,
        usage=RedPolicyUsage(),
        attempt_number=1,
        run_id="run-xss-error",
    )

    assert receipt.status == expected_status
    assert receipt.error_class == expected_class
    assert receipt.evidence_ids == ()
    assert len(transport.calls) == 1
    persisted = dispatcher.admission.journal.list_receipts(request.scope)
    assert persisted[0].status == expected_status
    assert persisted[0].request_count == 1
