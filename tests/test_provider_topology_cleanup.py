from datetime import datetime
from unittest.mock import Mock

import pytest
from sqlalchemy import event
from sqlmodel import Session, SQLModel, create_engine, select

from keep.api.core.dependencies import SINGLE_TENANT_UUID
from keep.api.models.db.provider import Provider
from keep.api.models.db.tenant import Tenant
from keep.api.models.db.topology import (
    TopologyApplication,
    TopologyService,
    TopologyServiceDependency,
    TopologyServiceInDto,
)
from keep.api.tasks import process_topology_task
from keep.providers.providers_service import ProvidersService
from keep.topologies.topologies_service import TopologiesService


@pytest.fixture
def topology_session(tmp_path):
    """Use real SQLite transactions and enforce the topology foreign keys."""
    engine = create_engine(f"sqlite:///{tmp_path / 'topology.db'}")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _record):
        connection.execute("PRAGMA foreign_keys = ON")

    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        session.add(
            Tenant(
                id=SINGLE_TENANT_UUID, name="Tenant", created_by="test"
            )
        )
        session.commit()
        yield session
    engine.dispose()


@pytest.fixture
def installed_provider(topology_session: Session, monkeypatch):
    provider = Provider(
        id="whitecloud-test-provider",
        tenant_id=SINGLE_TENANT_UUID,
        name="Test provider",
        type="whitecloud",
        installed_by="test",
        installation_time=datetime.now(),
        configuration_key="test-provider-config",
        validatedScopes={},
    )
    topology_session.add(provider)
    topology_session.commit()

    secret_manager = Mock()
    secret_manager.read_secret.return_value = {"authentication": {}}
    monkeypatch.setattr(
        "keep.providers.providers_service.SecretManagerFactory.get_secret_manager",
        lambda *_: secret_manager,
    )
    monkeypatch.setattr(
        "keep.providers.providers_service.ProvidersFactory.get_provider",
        lambda *_: Mock(),
    )
    return provider.id, secret_manager


def add_service(
    session: Session,
    name: str,
    provider_id: str,
    *,
    tenant_id: str = SINGLE_TENANT_UUID,
    is_manual: bool = False,
) -> TopologyService:
    service = TopologyService(
        service=name,
        display_name=name,
        source_provider_id=provider_id,
        tenant_id=tenant_id,
        is_manual=is_manual,
    )
    session.add(service)
    session.flush()
    return service


def test_deleting_provider_removes_its_nodes_and_links(topology_session, installed_provider):
    provider_id, secret_manager = installed_provider
    other_tenant = Tenant(
        id="other-tenant", name="Other tenant", created_by="test"
    )
    other_provider = Provider(
        **{
            **topology_session.get(Provider, provider_id).dict(),
            "id": "other-provider",
            "name": "Other provider",
            "configuration_key": "other-provider-config",
        }
    )
    topology_session.add_all([other_tenant, other_provider])
    topology_session.flush()

    removed = add_service(topology_session, "removed", provider_id)
    kept = add_service(topology_session, "other-provider-node", other_provider.id)
    manual = add_service(topology_session, "manual", provider_id, is_manual=True)
    foreign = add_service(
        topology_session, "other-tenant-node", provider_id, tenant_id=other_tenant.id
    )
    application = TopologyApplication(
        tenant_id=SINGLE_TENANT_UUID, name="Shared application", services=[removed, kept]
    )
    topology_session.add_all(
        [
            application,
            TopologyServiceDependency(
                service_id=removed.id, depends_on_service_id=kept.id
            ),
            TopologyServiceDependency(
                service_id=manual.id, depends_on_service_id=removed.id
            ),
            TopologyServiceDependency(
                service_id=manual.id, depends_on_service_id=kept.id
            ),
        ]
    )
    topology_session.commit()

    ProvidersService.delete_provider(SINGLE_TENANT_UUID, provider_id, topology_session)

    assert topology_session.get(Provider, provider_id) is None
    assert topology_session.get(Provider, other_provider.id) is not None
    assert topology_session.get(TopologyService, foreign.id) is not None
    nodes = TopologiesService.get_whitecloud_topology_data(
        SINGLE_TENANT_UUID, topology_session, include_empty_deps=True
    )
    assert {node.service for node in nodes} == {"manual", "other-provider-node"}
    remaining_edges = topology_session.exec(select(TopologyServiceDependency)).all()
    assert [
        (edge.service_id, edge.depends_on_service_id) for edge in remaining_edges
    ] == [(manual.id, kept.id)]
    assert [service.service for service in application.services] == [
        "other-provider-node"
    ]
    secret_manager.delete_secret.assert_called_once_with("test-provider-config")


def test_pull_cannot_restore_topology_after_provider_is_deleted(
    topology_session, installed_provider, monkeypatch
):
    provider_id, _ = installed_provider
    app_id = TopologyApplication(
        tenant_id=SINGLE_TENANT_UUID, name="Discovered application"
    ).id
    topology = [
        TopologyServiceInDto(
            source_provider_id=provider_id,
            service="old-hypervisor",
            display_name="Old hypervisor",
            application_relations={app_id: "Discovered application"},
        )
    ]
    engine = topology_session.get_bind()
    monkeypatch.setattr(
        process_topology_task, "get_session_sync", lambda: Session(engine)
    )
    monkeypatch.setattr(process_topology_task, "get_pusher_client", lambda: None)

    process_topology_task.process_topology(
        SINGLE_TENANT_UUID, topology, provider_id, "whitecloud"
    )
    assert topology_session.exec(select(TopologyService)).one().service == "old-hypervisor"

    ProvidersService.delete_provider(SINGLE_TENANT_UUID, provider_id, topology_session)

    process_topology_task.process_topology(
        SINGLE_TENANT_UUID, topology, provider_id, "whitecloud"
    )
    assert topology_session.exec(select(TopologyService)).all() == []
    assert topology_session.get(TopologyApplication, app_id).services == []


def test_provider_delete_rolls_back_if_topology_cleanup_fails(
    topology_session, installed_provider, monkeypatch
):
    provider_id, secret_manager = installed_provider
    node = add_service(topology_session, "original-node", provider_id)
    topology_session.commit()
    original_cleanup = TopologiesService.delete_provider_topology

    def fail_after_cleanup(*args):
        original_cleanup(*args)
        raise RuntimeError("simulated cleanup failure")

    monkeypatch.setattr(TopologiesService, "delete_provider_topology", fail_after_cleanup)

    with pytest.raises(RuntimeError, match="simulated cleanup failure"):
        ProvidersService.delete_provider(SINGLE_TENANT_UUID, provider_id, topology_session)

    assert topology_session.get(Provider, provider_id) is not None
    assert topology_session.get(TopologyService, node.id) is not None
    secret_manager.delete_secret.assert_not_called()
