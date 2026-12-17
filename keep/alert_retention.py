"""Purge inactive resolved alerts from Keep's PostgreSQL database.

Run with ``python -m keep.alert_retention`` and DATABASE_CONNECTION_STRING.
RETENTION_DATABASE_HOST can point the connection at the primary. RETENTION_DRY_RUN
defaults to true. A real run requires RETENTION_OBSERVATION_START (ISO 8601 with an
offset), recorded after all alert writers are updated and have audit events enabled.
"""

import json
import logging
import os
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Self

from sqlalchemy import (
    MetaData,
    String,
    Table,
    and_,
    case,
    cast,
    create_engine,
    func,
    inspect,
    or_,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.engine import Connection, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.pool import NullPool
from sqlmodel import select

from keep.api.models.alert import AlertStatus
from keep.api.models.db.alert import (
    Alert,
    AlertAudit,
    AlertEnrichment,
    AlertToIncident,
    CommentMention,
    LastAlert,
    LastAlertToIncident,
)
from keep.api.models.db.enrichment_event import EnrichmentEvent, EnrichmentLog
from keep.api.models.db.helpers import (
    ALERT_RETENTION_INGESTION_LOCK,
    NULL_FOR_DELETED_AT,
)
from keep.api.models.db.incident import Incident, IncidentStatus

logger = logging.getLogger(__name__)

# Also excludes jobs using the earlier WhiteMon script.
RUN_LOCK = "whitemon_keep_retention"
UUID_KEY = r"^([0-9a-f]{32}|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})$"
REQUIRED_TABLES = tuple(
    model.__table__
    for model in (
        Alert,
        AlertAudit,
        AlertEnrichment,
        AlertToIncident,
        CommentMention,
        Incident,
        LastAlert,
        LastAlertToIncident,
    )
)


@dataclass(frozen=True)
class RetentionOptions:
    days: int
    batch_size: int
    max_batches: int
    lock_timeout: int
    statement_timeout: int
    dry_run: bool
    observation_start: datetime | None

    @classmethod
    def from_env(cls) -> Self:
        def positive_integer(name: str, default: int) -> int:
            value = os.getenv(name, str(default))
            if not value.isascii() or not value.isdecimal() or int(value) <= 0:
                raise ValueError(f"{name} must be a positive integer")
            return int(value)

        dry_run_setting = os.getenv("RETENTION_DRY_RUN", "true").lower()
        if dry_run_setting not in ("true", "false"):
            raise ValueError("RETENTION_DRY_RUN must be true or false")
        dry_run = dry_run_setting == "true"

        observation_start = None
        observation_setting = os.getenv("RETENTION_OBSERVATION_START")
        if observation_setting:
            try:
                observation_start = datetime.fromisoformat(observation_setting)
            except ValueError:
                raise ValueError(
                    "RETENTION_OBSERVATION_START must be an ISO 8601 timestamp"
                ) from None
            if observation_start.utcoffset() is None:
                raise ValueError(
                    "RETENTION_OBSERVATION_START must have a timezone offset"
                )
            # Keep stores these timestamps as naive UTC.
            observation_start = observation_start.astimezone(UTC).replace(tzinfo=None)

        if not dry_run:
            if observation_start is None:
                raise ValueError(
                    "RETENTION_OBSERVATION_START is required for a real run"
                )
            if os.getenv("KEEP_AUDIT_EVENTS_ENABLED", "true") != "true":
                raise ValueError(
                    "A real run requires KEEP_AUDIT_EVENTS_ENABLED=true on all alert writers"
                )

        return cls(
            days=positive_integer("RETENTION_DAYS", 30),
            batch_size=positive_integer("RETENTION_BATCH_SIZE", 500),
            max_batches=positive_integer("RETENTION_MAX_BATCHES", 100),
            lock_timeout=positive_integer("RETENTION_LOCK_TIMEOUT_SECONDS", 3),
            statement_timeout=positive_integer(
                "RETENTION_STATEMENT_TIMEOUT_SECONDS", 30
            ),
            dry_run=dry_run,
            observation_start=observation_start,
        )


def _uuid_key(key):
    # The same column holds arbitrary fingerprints and UUIDs in both stored forms.
    return case((key.op("~*")(UUID_KEY), cast(key, UUID)))


def _is_active_link(link):
    return or_(link.c.deleted_at.is_(None), link.c.deleted_at == NULL_FOR_DELETED_AT)


def _has_other_owner(tenant_id, fingerprint, key):
    incident = Incident.__table__
    other_alert = Alert.__table__.alias("other_alert")
    uuid_key = _uuid_key(key)
    incident_owns_key = (
        select(1)
        .where(incident.c.tenant_id == tenant_id, incident.c.id == uuid_key)
        .exists()
    )
    other_alert_owns_key = (
        select(1)
        .where(
            other_alert.c.tenant_id == tenant_id,
            other_alert.c.fingerprint != fingerprint,
            or_(other_alert.c.fingerprint == key, other_alert.c.id == uuid_key),
        )
        .exists()
    )
    return or_(incident_owns_key, other_alert_owns_key)


def _incident_link_blocks_purge(link, cutoff):
    incident = Incident.__table__
    open_incident = (
        select(1)
        .where(
            incident.c.id == link.c.incident_id,
            incident.c.tenant_id == link.c.tenant_id,
            or_(
                incident.c.status.is_(None),
                incident.c.status.not_in(IncidentStatus.get_closed(True)),
            ),
        )
        .exists()
    )
    return or_(
        link.c.timestamp >= cutoff,
        link.c.deleted_at >= cutoff,
        and_(_is_active_link(link), open_incident),
    )


def _candidates(cutoff: datetime):
    current_alert = LastAlert.__table__
    latest_event = Alert.__table__.alias("latest_event")
    history = Alert.__table__.alias("history")
    enrichment = AlertEnrichment.__table__.alias("current_enrichment")
    current_link = LastAlertToIncident.__table__
    historical_link = AlertToIncident.__table__
    history_matches = and_(
        history.c.tenant_id == current_alert.c.tenant_id,
        history.c.fingerprint == current_alert.c.fingerprint,
    )

    # Audit and enrichment rows can refer to the fingerprint or to an event UUID.
    event_uuid = cast(history.c.id, String)
    compact_uuid = func.replace(event_uuid, "-", "")
    event_keys = (
        event_uuid,
        compact_uuid,
        func.upper(event_uuid),
        func.upper(compact_uuid),
    )

    def has_recent_activity(activity, key):
        by_fingerprint = (
            select(1)
            .where(
                activity.c.tenant_id == current_alert.c.tenant_id,
                activity.c.timestamp >= cutoff,
                key == current_alert.c.fingerprint,
            )
            .exists()
        )
        by_event_id = (
            select(1)
            .select_from(
                history.join(
                    activity,
                    and_(
                        activity.c.tenant_id == history.c.tenant_id,
                        key.in_(event_keys),
                    ),
                )
            )
            .where(history_matches, activity.c.timestamp >= cutoff)
            .exists()
        )
        return or_(by_fingerprint, by_event_id)

    enrichment_fields = cast(enrichment.c.enrichments, JSONB)
    event_fields = cast(latest_event.c.event, JSONB)
    effective_status = case(
        (enrichment_fields.has_key("status"), enrichment_fields["status"].astext),
        else_=event_fields["status"].astext,
    )
    valid_enrichment = or_(
        enrichment.c.id.is_(None),
        and_(
            func.jsonb_typeof(enrichment_fields) == "object",
            ~_has_other_owner(
                current_alert.c.tenant_id,
                current_alert.c.fingerprint,
                enrichment.c.alert_fingerprint,
            ),
        ),
    )

    recent_event = (
        select(1).where(history_matches, history.c.timestamp >= cutoff).exists()
    )
    recent_enrichment = has_recent_activity(
        AlertEnrichment.__table__, AlertEnrichment.__table__.c.alert_fingerprint
    )
    # Audit timestamps also capture new receptions of older provider events.
    recent_audit = has_recent_activity(
        AlertAudit.__table__, AlertAudit.__table__.c.fingerprint
    )

    protected_current_link = (
        select(1)
        .where(
            current_link.c.tenant_id == current_alert.c.tenant_id,
            current_link.c.fingerprint == current_alert.c.fingerprint,
            _incident_link_blocks_purge(current_link, cutoff),
        )
        .exists()
    )
    protected_historical_link = (
        select(1)
        .select_from(
            history.join(
                historical_link,
                and_(
                    historical_link.c.alert_id == history.c.id,
                    historical_link.c.tenant_id == history.c.tenant_id,
                ),
            )
        )
        .where(history_matches, _incident_link_blocks_purge(historical_link, cutoff))
        .exists()
    )

    return (
        select(
            current_alert.c.tenant_id,
            current_alert.c.fingerprint,
            current_alert.c.alert_id,
        )
        .select_from(current_alert)
        .join(
            latest_event,
            and_(
                latest_event.c.id == current_alert.c.alert_id,
                latest_event.c.tenant_id == current_alert.c.tenant_id,
                latest_event.c.fingerprint == current_alert.c.fingerprint,
            ),
        )
        .outerjoin(
            enrichment,
            and_(
                enrichment.c.tenant_id == current_alert.c.tenant_id,
                enrichment.c.alert_fingerprint == current_alert.c.fingerprint,
            ),
        )
        .where(
            effective_status == AlertStatus.RESOLVED.value,
            func.jsonb_typeof(event_fields) == "object",
            valid_enrichment,
            current_alert.c.timestamp < cutoff,
            ~recent_event,
            ~recent_enrichment,
            ~recent_audit,
            ~protected_current_link,
            ~protected_historical_link,
        )
        .order_by(
            current_alert.c.timestamp,
            current_alert.c.tenant_id,
            current_alert.c.fingerprint,
        )
    )


def _remove_current_incident_links(
    connection: Connection, tenant_id: str, fingerprint: str
) -> int:
    """Unlink the alert and refresh the affected incidents' alert counts."""
    current_links = LastAlertToIncident.__table__
    incident = Incident.__table__
    delete_links = (
        current_links.delete()
        .where(
            current_links.c.tenant_id == tenant_id,
            current_links.c.fingerprint == fingerprint,
        )
        .returning(current_links.c.incident_id)
    )
    incident_ids = connection.execute(delete_links).scalars().all()
    if not incident_ids:
        return 0

    remaining_links = (
        select(func.count())
        .select_from(current_links)
        .where(
            current_links.c.tenant_id == tenant_id,
            current_links.c.incident_id == incident.c.id,
            _is_active_link(current_links),
        )
        .scalar_subquery()
    )
    connection.execute(
        incident.update()
        .where(incident.c.tenant_id == tenant_id, incident.c.id.in_(incident_ids))
        .values(alerts_count=remaining_links)
    )
    return len(incident_ids)


def _purge_batch(
    connection: Connection, tables: dict[str, Table], candidate, batch_size: int
) -> Counter[str]:
    """Delete eligible rows and leave the current event in place until the final batch."""
    tenant_id, fingerprint, latest_event_id = candidate
    counts = Counter()
    alert = Alert.__table__
    audit = AlertAudit.__table__
    enrichment = AlertEnrichment.__table__
    same_alert = and_(
        alert.c.tenant_id == tenant_id, alert.c.fingerprint == fingerprint
    )

    def delete_rows(table, *filters):
        counts[table.name] += connection.execute(
            table.delete().where(*filters)
        ).rowcount

    historical_events = (
        select(alert.c.id)
        .where(same_alert, alert.c.id != latest_event_id)
        .order_by(alert.c.timestamp, alert.c.id)
        .limit(batch_size)
    )
    event_ids = connection.execute(historical_events).scalars().all()
    final_batch = not event_ids
    if final_batch:
        event_ids = [latest_event_id]

    activity_keys = set()
    for event_id in event_ids:
        uuid_text = str(event_id)
        activity_keys.update(
            (uuid_text, event_id.hex, uuid_text.upper(), event_id.hex.upper())
        )
    # Fingerprint-wide activity belongs to the final batch.
    if final_batch:
        activity_keys.add(fingerprint)
    else:
        activity_keys.discard(fingerprint)

    # Clean audit rows while their events still exist, allowing a fingerprint with
    # a large audit history to span several transactions.
    audit_query = (
        select(audit.c.id)
        .where(
            audit.c.tenant_id == tenant_id,
            audit.c.fingerprint.in_(activity_keys),
            ~_has_other_owner(tenant_id, fingerprint, audit.c.fingerprint),
        )
        .order_by(audit.c.timestamp, audit.c.id)
        .limit(batch_size)
    )
    audit_ids = connection.execute(audit_query).scalars().all()
    if audit_ids:
        mention = CommentMention.__table__
        delete_rows(mention, mention.c.comment_id.in_(audit_ids))
        delete_rows(audit, audit.c.id.in_(audit_ids))
    if len(audit_ids) == batch_size:
        return counts

    for name in (AlertToIncident.__tablename__, "alerttogroup"):
        link = tables.get(name)
        if link is not None:
            delete_rows(
                link, link.c.alert_id.in_(event_ids), link.c.tenant_id == tenant_id
            )

    if EnrichmentEvent.__tablename__ in tables:
        events = EnrichmentEvent.__table__
        event_filter = and_(
            events.c.tenant_id == tenant_id, events.c.alert_id.in_(event_ids)
        )
        if EnrichmentLog.__tablename__ in tables:
            logs = EnrichmentLog.__table__
            delete_rows(
                logs,
                logs.c.enrichment_event_id.in_(select(events.c.id).where(event_filter)),
            )
        delete_rows(events, event_filter)

    key = enrichment.c.alert_fingerprint
    delete_rows(
        enrichment,
        enrichment.c.tenant_id == tenant_id,
        key.in_(activity_keys),
        ~_has_other_owner(tenant_id, fingerprint, key),
    )

    if final_batch:
        counts[LastAlertToIncident.__tablename__] += _remove_current_incident_links(
            connection, tenant_id, fingerprint
        )
        current_alert = LastAlert.__table__
        delete_rows(
            current_alert,
            current_alert.c.tenant_id == tenant_id,
            current_alert.c.fingerprint == fingerprint,
        )

    delete_rows(alert, same_alert, alert.c.id.in_(event_ids))
    return counts


def _inspect_tables(connection: Connection) -> dict[str, Table]:
    inspector = inspect(connection)
    existing_tables = set(inspector.get_table_names(schema="public"))
    tables = {table.name: table for table in REQUIRED_TABLES}
    missing_tables = tables.keys() - existing_tables
    if missing_tables:
        raise RuntimeError(f"Missing Keep tables: {', '.join(sorted(missing_tables))}")
    for model in (EnrichmentEvent, EnrichmentLog):
        if model.__tablename__ in existing_tables:
            tables[model.__tablename__] = model.__table__
    if "alerttogroup" in existing_tables:
        # The original migration created this FK, but Keep no longer has a model for it.
        tables["alerttogroup"] = Table(
            "alerttogroup",
            MetaData(),
            autoload_with=connection,
            resolve_fks=False,
        )
    purged_tables = {
        Alert.__tablename__,
        LastAlert.__tablename__,
        AlertAudit.__tablename__,
        AlertEnrichment.__tablename__,
        EnrichmentEvent.__tablename__,
    }
    supported_dependencies = {
        ("alerttoincident", "alert"),
        ("alerttogroup", "alert"),
        ("lastalert", "alert"),
        ("lastalerttoincident", "lastalert"),
        ("commentmention", "alertaudit"),
        ("enrichmentevent", "alert"),
        ("enrichmentlog", "enrichmentevent"),
    }
    foreign_keys_by_table = inspector.get_multi_foreign_keys(schema="public")
    for (schema, child), constraints in foreign_keys_by_table.items():
        for fk in constraints:
            parent = fk["referred_table"]
            if (
                parent in purged_tables
                and (child, parent) not in supported_dependencies
            ):
                raise RuntimeError(
                    f"Unsupported Keep dependency: {schema}.{child} → {parent}"
                )
    return tables


def _prepare_transaction(connection: Connection, options: RetentionOptions):
    connection.execute(text("SET LOCAL search_path TO public"))
    connection.execute(
        select(
            func.set_config("lock_timeout", f"{options.lock_timeout}s", True),
            func.set_config("statement_timeout", f"{options.statement_timeout}s", True),
        )
    )


def _purge_batches(
    connection: Connection,
    options: RetentionOptions,
    candidates,
    tables: dict[str, Table],
) -> Counter[str]:
    quote = connection.dialect.identifier_preparer.quote
    table_names = ", ".join(quote(name) for name in sorted(tables))
    lock_writers = text(f"LOCK TABLE {table_names} IN SHARE ROW EXCLUSIVE MODE")
    lock_deduplication = select(
        func.pg_advisory_xact_lock(func.hashtext(ALERT_RETENTION_INGESTION_LOCK))
    )
    current_alert = LastAlert.__table__
    totals = Counter()

    for batch_number in range(1, options.max_batches + 1):
        with connection.begin():
            _prepare_transaction(connection, options)
            candidate = connection.execute(candidates.limit(1)).first()
            if candidate is None:
                break

            # Match the ingestion lock order before blocking other table writes.
            connection.execute(lock_deduplication)
            connection.execute(lock_writers)

            recheck = candidates.where(
                current_alert.c.tenant_id == candidate.tenant_id,
                current_alert.c.fingerprint == candidate.fingerprint,
                current_alert.c.alert_id == candidate.alert_id,
            ).limit(1)
            still_eligible = connection.execute(recheck).first()
            if still_eligible is None:
                continue

            counts = _purge_batch(
                connection, tables, still_eligible, options.batch_size
            )

        totals.update(counts)
        logger.info("Committed batch %s %s", batch_number, json.dumps(counts))

    return totals


def run(connection: Connection, options: RetentionOptions):
    """Preview candidates or run the purge using one PostgreSQL connection."""
    with connection.begin():
        if options.dry_run:
            connection.execute(text("SET TRANSACTION READ ONLY"))
        _prepare_transaction(connection, options)
        now = connection.scalar(select(func.timezone("UTC", func.clock_timestamp())))
        cutoff = now - timedelta(days=options.days)
        # Older enrichment rows may still carry their creation timestamp even
        # after edits. Wait until the cutoff reaches the start of reliable tracking.
        observation_complete = (
            options.observation_start is not None
            and options.observation_start <= cutoff
        )
        candidates = _candidates(cutoff)
        if options.dry_run:
            preview = connection.execute(candidates.limit(options.batch_size)).all()
            return {
                "dry_run": True,
                "candidate_fingerprints": len(preview),
                "preview_limit": options.batch_size,
                "tracking_ready": observation_complete,
                "deleted": {},
            }
        if not observation_complete:
            return {"dry_run": False, "observing": True, "deleted": {}}
        if connection.scalar(select(func.pg_is_in_recovery())):
            raise RuntimeError("A real run requires the PostgreSQL primary")
        tables = _inspect_tables(connection)
        if not connection.scalar(
            select(func.pg_try_advisory_lock(func.hashtext(RUN_LOCK)))
        ):
            return {
                "dry_run": False,
                "skipped": "another retention job is running",
                "deleted": {},
            }

    try:
        totals = _purge_batches(connection, options, candidates, tables)
    finally:
        if not connection.invalidated:
            with connection.begin():
                connection.execute(
                    select(func.pg_advisory_unlock(func.hashtext(RUN_LOCK)))
                )
    return {"dry_run": False, "deleted": dict(totals)}


def main() -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    try:
        options = RetentionOptions.from_env()
        dsn = os.getenv("DATABASE_CONNECTION_STRING")
        if not dsn:
            raise ValueError("DATABASE_CONNECTION_STRING is required")
        try:
            url = make_url(dsn)
        except (SQLAlchemyError, ValueError):
            raise ValueError("Invalid DATABASE_CONNECTION_STRING") from None
        if url.get_backend_name() != "postgresql":
            raise ValueError("Alert retention requires PostgreSQL")
        primary_host = os.getenv("RETENTION_DATABASE_HOST", "").strip()
        if primary_host:
            url = url.difference_update_query(["host"]).set(host=primary_host)

        # Keep one backend session across commits and close it when the job exits.
        engine = create_engine(
            url,
            poolclass=NullPool,
            isolation_level="READ COMMITTED",
            hide_parameters=True,
            connect_args={"connect_timeout": 10},
        )
        try:
            with engine.connect() as connection:
                logger.info("%s", json.dumps(run(connection, options)))
        finally:
            engine.dispose()
    except (ValueError, RuntimeError, OverflowError) as exc:
        logger.error("%s", exc)
        return 1
    except SQLAlchemyError as exc:
        logger.error(
            "PostgreSQL retention failed (%s, SQLSTATE %s)",
            type(exc).__name__,
            getattr(getattr(exc, "orig", None), "pgcode", None) or "none",
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
