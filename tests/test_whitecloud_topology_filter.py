from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from keep.topologies.topologies_service import TopologiesService

_ids: dict[str, int] = {}


def node(name: str, category: str, deps: list[tuple[str, str]] = ()):
    """Fake TopologyService with outgoing dependencies (target name, protocol)."""
    _ids.setdefault(name, len(_ids) + 1)
    for target, _ in deps:
        _ids.setdefault(target, len(_ids) + 1)
    return SimpleNamespace(
        id=_ids[name],
        display_name=name,
        category=category,
        dependencies=[
            SimpleNamespace(depends_on_service_id=_ids[target], protocol=protocol)
            for target, protocol in deps
        ],
    )


def names(services):
    return {s.display_name for s in services}


def physical_stack(host: str) -> list:
    """Host physical resources only point to the host through runs_on."""
    return [
        node(
            f"{host}-dp",
            "dataplane",
            [(f"{host}-bond", "connected_to"), (host, "runs_on")],
        ),
        node(
            f"{host}-bond", "bond", [(f"{host}-nic", "connected_to"), (host, "runs_on")]
        ),
        node(
            f"{host}-nic",
            "physical-interface",
            [(f"{host}-swp", "connected_to"), (host, "runs_on")],
        ),
        node(
            f"{host}-swp",
            "switch-port",
            [(f"{host}-po", "connected_to"), (host, "runs_on")],
        ),
        node(
            f"{host}-po", "port-channel", [("leaf", "connected_to"), (host, "runs_on")]
        ),
    ]


def build():
    return [
        node("hv1", "hypervisor"),
        node("hv2", "hypervisor"),
        *physical_stack("hv1"),
        *physical_stack("hv2"),
        node("leaf", "leaf", [("hv1", "runs_on")]),
        node("p-a", "port", [("hv1", "connected_to")]),
        node("p-b", "port", [("hv1", "connected_to")]),
        node("vm-a", "instance", [("p-a", "connected_to"), ("hv1", "runs_on")]),
        node("vm-b", "instance", [("p-b", "connected_to"), ("hv1", "runs_on")]),
        node("vm-z", "instance", [("hv2", "runs_on")]),
    ]


def test_keeps_physical_resources_of_selected_hypervisors():
    result = names(
        TopologiesService._filter_whitecloud_topology_services(
            build(), hypervisor_name="hv1", max_vms_per_hypervisor=3
        )
    )
    assert {
        "hv1",
        "hv1-dp",
        "hv1-bond",
        "hv1-nic",
        "hv1-swp",
        "hv1-po",
        "leaf",
    } <= result
    # The other host is not selected, so neither is its physical stack.
    assert not {n for n in result if n.startswith("hv2")}
    assert "vm-z" not in result


def test_limit_is_not_bypassed_through_the_hypervisor():
    result = names(
        TopologiesService._filter_whitecloud_topology_services(
            build(), hypervisor_name="hv1", max_vms_per_hypervisor=1
        )
    )
    assert "vm-a" in result and "p-a" in result
    # vm-b and its port point at hv1 but were cut by the limit.
    assert "vm-b" not in result and "p-b" not in result
    assert "hv1-dp" in result


def hypervisors(**filters):
    result = names(
        TopologiesService._filter_whitecloud_topology_services(build(), **filters)
    )
    return {n for n in result if n in {"hv1", "hv2"}}


def test_shows_only_first_hypervisor_by_default():
    assert hypervisors() == {"hv1"}
    assert hypervisors(max_vms_per_hypervisor=1) == {"hv1"}


def test_default_skips_hypervisors_without_vms():
    services = [node("hv0", "hypervisor"), *build()]
    result = names(TopologiesService._filter_whitecloud_topology_services(services))
    assert "hv1" in result
    assert "hv0" not in result and "hv2" not in result


def test_default_returns_everything_without_hosted_vms():
    services = [node("hv0", "hypervisor"), node("manual", "service")]
    result = TopologiesService._filter_whitecloud_topology_services(
        services, max_vms_per_hypervisor=3
    )
    assert names(result) == {"hv0", "manual"}


def test_vm_regex_searches_every_hypervisor():
    assert hypervisors(vm_name_regex="^vm-z$") == {"hv2"}


def test_shared_leaf_does_not_pull_in_other_hypervisors():
    # The leaf is shared by both hosts and has a runs_on link to hv1.
    result = names(
        TopologiesService._filter_whitecloud_topology_services(
            build(), hypervisor_name="^hv2$"
        )
    )
    assert {"hv2", "hv2-po", "leaf", "vm-z"} <= result
    assert not {n for n in result if n.startswith("hv1")}


@pytest.mark.parametrize(
    "pattern, expected",
    [
        (".*", {"hv1", "hv2"}),
        ("^HV[2-9]$", {"hv2"}),
        ("hv1|hv2", {"hv1", "hv2"}),
        ("v1", {"hv1"}),
        ("^v1", set()),
    ],
)
def test_hypervisor_name_is_a_regex(pattern, expected):
    assert hypervisors(hypervisor_name=pattern) == expected


@pytest.mark.parametrize("field", ["hypervisor_name", "vm_name_regex"])
def test_invalid_regex_is_rejected(field):
    with pytest.raises(HTTPException) as exc:
        hypervisors(**{field: "["})
    assert exc.value.status_code == 422


def test_no_limit_keeps_every_vm_of_the_hypervisor():
    services = build() + [
        node(f"extra-{i}", "instance", [("hv1", "runs_on")]) for i in range(5)
    ]

    def vm_count(**filters):
        result = TopologiesService._filter_whitecloud_topology_services(
            services, **filters
        )
        return sum(s.category == "instance" for s in result)

    assert vm_count() == 7
    assert vm_count(max_vms_per_hypervisor=3) == 3
