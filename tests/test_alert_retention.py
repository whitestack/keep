from contextlib import nullcontext
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from sqlalchemy.dialects import postgresql

from keep import alert_retention as retention
from keep.api.bl.dismissal_expiry_bl import DismissalExpiryBl
from keep.api.core import db
from keep.api.models.action_type import ActionType
from keep.api.tasks import process_event_task

DATABASE_NOW = datetime(2026, 12, 1)
DEFAULT_CUTOFF = datetime(2026, 11, 1)


@pytest.fixture(autouse=True)
def default_retention_settings(monkeypatch):
    for name in (
        "RETENTION_DAYS",
        "RETENTION_DRY_RUN",
        "RETENTION_BATCH_SIZE",
        "RETENTION_MAX_BATCHES",
        "RETENTION_LOCK_TIMEOUT_SECONDS",
        "RETENTION_STATEMENT_TIMEOUT_SECONDS",
        "RETENTION_OBSERVATION_START",
        "KEEP_AUDIT_EVENTS_ENABLED",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def retention_connection():
    connection = Mock(dialect=postgresql.dialect(), invalidated=False)
    connection.begin.side_effect = nullcontext
    connection.scalar.return_value = DATABASE_NOW
    return connection


def test_real_run_requires_observation_start_and_audit(monkeypatch):
    assert retention.RetentionOptions.from_env().dry_run
    monkeypatch.setenv("RETENTION_DRY_RUN", "false")
    with pytest.raises(ValueError, match="OBSERVATION_START is required"):
        retention.RetentionOptions.from_env()
    monkeypatch.setenv("RETENTION_OBSERVATION_START", "2026-10-31T19:00:00-05:00")
    assert retention.RetentionOptions.from_env().observation_start == DEFAULT_CUTOFF
    monkeypatch.setenv("KEEP_AUDIT_EVENTS_ENABLED", "false")
    with pytest.raises(ValueError, match="KEEP_AUDIT_EVENTS_ENABLED=true"):
        retention.RetentionOptions.from_env()


def test_preview_is_read_only_and_uses_the_activity_filters(retention_connection):
    retention_connection.execute.return_value.all.return_value = [Mock()]
    options = retention.RetentionOptions.from_env()

    result = retention.run(retention_connection, options)

    assert result == {
        "dry_run": True,
        "candidate_fingerprints": 1,
        "preview_limit": options.batch_size,
        "tracking_ready": False,
        "deleted": {},
    }
    statements = [call.args[0] for call in retention_connection.execute.call_args_list]
    assert str(statements[0]) == "SET TRANSACTION READ ONLY"
    assert all(not statement.is_dml for statement in statements)
    query = statements[-1].compile(dialect=postgresql.dialect())
    assert "resolved" in query.params.values()
    assert DEFAULT_CUTOFF in query.params.values()
    for filter_ in (
        "history.timestamp >=",
        "alertenrichment.timestamp >=",
        "alertaudit.timestamp >=",
        "lastalerttoincident.deleted_at",
        "alerttoincident.deleted_at",
    ):
        assert filter_ in str(query)


def test_incomplete_observation_skips_all_deletes(monkeypatch, retention_connection):
    options = replace(
        retention.RetentionOptions.from_env(),
        dry_run=False,
        observation_start=DEFAULT_CUTOFF + timedelta(seconds=1),
    )
    inspect_tables = Mock()
    monkeypatch.setattr(retention, "_inspect_tables", inspect_tables)

    result = retention.run(retention_connection, options)

    assert result == {"dry_run": False, "observing": True, "deleted": {}}
    inspect_tables.assert_not_called()


def test_candidate_changed_while_waiting_for_locks_is_skipped(
    monkeypatch, retention_connection
):
    connection = retention_connection
    # Database time, replication status, and successful acquisition of the job lock.
    connection.scalar.side_effect = [DATABASE_NOW, False, True]
    candidate = SimpleNamespace(
        tenant_id="tenant", fingerprint="fingerprint", alert_id=uuid4()
    )
    # The alert is eligible on the first scan but fails the check under the lock.
    connection.execute.return_value.first.side_effect = [candidate, None, None]
    monkeypatch.setattr(
        retention, "_inspect_tables", Mock(return_value={"alert": None})
    )
    purge_batch = Mock()
    monkeypatch.setattr(retention, "_purge_batch", purge_batch)
    options = replace(
        retention.RetentionOptions.from_env(),
        dry_run=False,
        observation_start=DEFAULT_CUTOFF,
    )

    result = retention.run(connection, options)

    assert result["deleted"] == {}
    purge_batch.assert_not_called()
    statements = [call.args[0] for call in connection.execute.call_args_list]
    table_lock_index = next(
        i
        for i, statement in enumerate(statements)
        if str(statement).startswith("LOCK TABLE")
    )
    assert "pg_advisory_xact_lock" in str(statements[table_lock_index - 1])
    recheck = statements[table_lock_index + 1].compile()
    assert candidate.alert_id in recheck.params.values()
    assert "pg_advisory_unlock" in str(statements[-1])


@pytest.mark.parametrize(
    "final_batch",
    [
        pytest.param(False, id="historical-events"),
        pytest.param(True, id="current-event"),
    ],
)
def test_batch_preserves_current_pointer_until_final_delete(final_batch):
    connection = Mock()
    latest_id, historical_id, audit_id = uuid4(), uuid4(), uuid4()
    historical_ids = [] if final_batch else [historical_id]
    connection.execute.return_value.scalars.return_value.all.side_effect = [
        historical_ids,
        [audit_id],
        [],  # No incident links to update in the final batch.
    ]
    connection.execute.return_value.rowcount = 1
    tables = {table.name: table for table in retention.REQUIRED_TABLES}
    candidate = ("tenant", "fingerprint", latest_id)

    retention._purge_batch(connection, tables, candidate, batch_size=2)

    statements = [call.args[0] for call in connection.execute.call_args_list]
    deleted_tables = [
        statement.table.name for statement in statements if statement.is_delete
    ]
    assert deleted_tables[:2] == ["commentmention", "alertaudit"]
    assert deleted_tables[-1] == "alert"
    assert ("lastalert" in deleted_tables) is final_batch
    assert ("lastalerttoincident" in deleted_tables) is final_batch

    audit_query = statements[1].compile()
    alert_id = latest_id if final_batch else historical_id
    assert any(
        alert_id.hex in value
        for value in audit_query.params.values()
        if isinstance(value, list)
    )


@pytest.mark.parametrize(
    "use_batch", [pytest.param(True, id="bulk"), pytest.param(False, id="single")]
)
def test_enrichment_edit_sets_timestamp_even_without_audit(monkeypatch, use_batch):
    session = Mock()
    enrichment = SimpleNamespace(
        id=uuid4(), alert_fingerprint="fingerprint", enrichments={"status": "resolved"}
    )
    session.exec.return_value.all.return_value = [enrichment]
    monkeypatch.setattr(db, "get_enrichment_with_session", lambda *_: enrichment)
    started_at = datetime.now(UTC).replace(tzinfo=None)
    action = (ActionType.WORKFLOW_ENRICH, "system", "Edit note")
    if use_batch:
        db.batch_enrich(
            "tenant",
            ["fingerprint"],
            {"note": "updated"},
            *action,
            session=session,
            audit_enabled=False,
        )
    else:
        db._enrich_entity(
            session,
            "tenant",
            "fingerprint",
            {"note": "updated"},
            *action,
            audit_enabled=False,
        )

    params = session.execute.call_args.args[0].compile().params
    assert params["enrichments"] == {"status": "resolved", "note": "updated"}
    assert params["timestamp"] >= started_at
    assert params["timestamp"].tzinfo is None
    session.add.assert_not_called()
    session.add_all.assert_not_called()
    session.commit.assert_called_once()


def test_dismissal_watcher_sets_enrichment_timestamp(monkeypatch):
    session = Mock()
    session.exec.return_value.first.return_value = None
    enrichment = SimpleNamespace(
        tenant_id="tenant",
        alert_fingerprint="fingerprint",
        enrichments={"status": "suppressed", "dismissed": True},
        timestamp=datetime(2026, 9, 1),
    )
    monkeypatch.setattr(
        DismissalExpiryBl, "get_alerts_with_expired_dismissals", lambda _: [enrichment]
    )
    monkeypatch.setattr(
        "keep.api.bl.dismissal_expiry_bl.get_pusher_client", lambda: None
    )
    started_at = datetime.now(UTC).replace(tzinfo=None)

    DismissalExpiryBl.check_dismissal_expiry(Mock(), session)

    assert enrichment.timestamp >= started_at
    assert enrichment.enrichments["dismissed"] is False
    assert "status" not in enrichment.enrichments
    assert session.add.call_args_list[0].args[0] is enrichment
    audit = session.add.call_args_list[1].args[0]
    assert audit.action == ActionType.DISMISSAL_EXPIRED.value
    session.commit.assert_called_once()


def test_maintenance_recovery_audits_the_committed_status_change():
    session = Mock()
    session.exec.return_value.rowcount = 1
    alert = SimpleNamespace(
        id=uuid4(),
        tenant_id="tenant",
        fingerprint="fingerprint",
        event={"status": "maintenance", "previous_status": "resolved"},
    )

    assert db.recover_prev_alert_status(alert, session)

    assert [call[0] for call in session.method_calls] == ["exec", "add", "commit"]
    update = session.exec.call_args.args[0].compile()
    assert update.params["event"]["status"] == "resolved"
    audit = session.add.call_args.args[0]
    assert audit.action == ActionType.MAINTENANCE_EXPIRED.value
    assert audit.fingerprint == alert.fingerprint


@pytest.mark.parametrize(
    ("last_hash", "full_duplicate", "partial_duplicate"),
    [
        pytest.param(None, False, False, id="alert-purged"),
        pytest.param("different", False, True, id="hash-changed"),
        pytest.param("matching", True, False, id="same-hash"),
    ],
)
def test_full_duplicate_rechecks_the_current_hash_after_the_lock(
    monkeypatch, last_hash, full_duplicate, partial_duplicate
):
    session = Mock()
    session.get_bind.return_value.dialect.name = "postgresql"
    event = SimpleNamespace(
        fingerprint="fingerprint",
        alert_hash="matching",
        isFullDuplicate=True,
        isPartialDuplicate=False,
    )

    def get_last_alert(tenant_id, fingerprint, passed_session, *, for_update):
        lock_query = session.exec.call_args.args[0]
        assert "pg_advisory_xact_lock_shared" in str(lock_query)
        assert (tenant_id, fingerprint, passed_session, for_update) == (
            "tenant",
            event.fingerprint,
            session,
            True,
        )
        return SimpleNamespace(alert_hash=last_hash) if last_hash else None

    monkeypatch.setattr(
        process_event_task, "get_last_alert_by_fingerprint", get_last_alert
    )

    result = process_event_task._is_current_duplicate("tenant", event, session)

    assert result is full_duplicate
    assert event.isFullDuplicate is full_duplicate
    assert event.isPartialDuplicate is partial_duplicate
