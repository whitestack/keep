import logging
from uuid import UUID

from keep.api.core.db import get_session_sync
from keep.api.core.dependencies import get_pusher_client
from keep.api.models.db.topology import (
    TopologyApplicationDtoIn,
    TopologyService,
    TopologyServiceDependency,
    TopologyServiceDtoIn,
    TopologyServiceInDto,
)
from keep.topologies.topologies_service import TopologiesService

logger = logging.getLogger(__name__)

TIMES_TO_RETRY_JOB = 5  # the number of times to retry the job in case of failure


def process_topology(
    tenant_id: str,
    topology_data: list[TopologyServiceInDto],
    provider_id: str,
    provider_type: str,
    *,
    require_installed_provider: bool = True,
) -> None:
    """Replace the provider's topology while holding its installation lock."""
    extra = {"provider_id": provider_id, "tenant_id": tenant_id}
    if not topology_data:
        logger.info(
            "No topology data to process",
            extra=extra,
        )
        return

    logger.info("Processing topology data", extra=extra)
    with get_session_sync() as session:
        if require_installed_provider and not TopologiesService.lock_installed_provider(
            tenant_id, provider_id, session
        ):
            logger.info("Skipping topology for a removed provider", extra=extra)
            return

        logger.debug("Deleting existing topology data", extra=extra)
        try:
            TopologiesService.delete_provider_topology(tenant_id, provider_id, session)
        except Exception:
            logger.exception("Failed to delete existing topology data", extra=extra)
            raise

        logger.debug("Creating new topology data", extra=extra)
        # Assign database IDs before building relationships between services.
        service_ids: dict[str, int] = {}
        for service in topology_data:
            db_service = TopologyService(
                **service.dict(exclude={"dependencies"}), tenant_id=tenant_id
            )
            session.add(db_service)
            session.flush()
            assert db_service.id is not None
            service_ids[service.service] = db_service.id

        applications: dict[UUID, TopologyApplicationDtoIn] = {}
        for service in topology_data:
            service_id = service_ids[service.service]
            for app_id, app_name in (service.application_relations or {}).items():
                if app_id not in applications:
                    applications[app_id] = TopologyApplicationDtoIn(
                        id=app_id, name=app_name
                    )
                application = applications[app_id]
                application.name = app_name
                application.services.append(TopologyServiceDtoIn(id=service_id))

            for dependency, protocol in service.dependencies.items():
                target_id = service_ids.get(dependency)
                if target_id is None:
                    logger.debug(
                        "Found a dangling service, skipping",
                        extra={
                            **extra,
                            "service": service.service,
                            "dependency": dependency,
                        },
                    )
                    continue
                session.add(
                    TopologyServiceDependency(
                        service_id=service_id,
                        depends_on_service_id=target_id,
                        protocol=protocol,
                    )
                )

        session.commit()

        # Application updates use their own commits, so reacquire the lock each time.
        for application in applications.values():
            if (
                require_installed_provider
                and not TopologiesService.lock_installed_provider(
                    tenant_id, provider_id, session
                )
            ):
                break
            TopologiesService.create_or_update_application(
                tenant_id=tenant_id, application=application, session=session
            )

    try:
        pusher_client = get_pusher_client()
        if pusher_client:
            pusher_client.trigger(
                f"private-{tenant_id}",
                "topology-update",
                {"providerId": provider_id, "providerType": provider_type},
            )
    except Exception:
        logger.exception("Failed to push topology update to the client", extra=extra)

    logger.info(
        "Created new topology data",
        extra=extra,
    )


async def async_process_topology(*args, **kwargs):
    return process_topology(*args, **kwargs)
