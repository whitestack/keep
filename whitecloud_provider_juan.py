"""Build the WhiteCloud topology for Keep."""

import dataclasses
import datetime
import ipaddress
import json
import logging
import os
import re
import time
from collections import defaultdict
from dataclasses import asdict
from typing import List, Literal, Optional
from urllib.parse import urlsplit

import pydantic
import requests

from keep.api.models.alert import AlertDto, AlertSeverity, AlertStatus
from keep.api.models.db.topology import TopologyServiceInDto
from keep.contextmanager.contextmanager import ContextManager
from keep.providers.base.base_provider import BaseTopologyProvider, ProviderHealthMixin
from keep.providers.base.provider_exceptions import GetAlertException
from keep.providers.datadog_provider.datadog_alert_format_description import (
    DatadogAlertFormatDescription,
)
from keep.providers.models.provider_config import ProviderConfig, ProviderScope
from keep.providers.models.provider_method import ProviderMethod
from keep.providers.providers_factory import ProvidersFactory
from keep.providers.whitecloud_provider.metrics_client import (
    TRAFFIC_WINDOW,
    MetricsClient,
    libvirt_instance,
    traffic_description,
)
from keep.providers.whitecloud_provider.physical_metrics import enrich_physical_ports
from keep.providers.whitecloud_provider.physical_topology import (
    InventoryEntry,
    TopologyHelperClient,
    add_physical_topology,
)
from keep.validation.fields import HttpsUrl


logger = logging.getLogger(__name__)

DEFAULT_RX_QUERY = (
    "rate(libvirt_domain_interface_stats_receive_bytes_total"
    "{instance=${instance}}[${window}]) * 8"
)
DEFAULT_TX_QUERY = (
    "rate(libvirt_domain_interface_stats_transmit_bytes_total"
    "{instance=${instance}}[${window}]) * 8"
)
DEFAULT_CPU_QUERY = (
    "100 * sum by (instance, domain) ("
    "rate(libvirt_domain_vcpu_time_seconds_total{instance=${instance}}[${window}]))"
    " / on (instance, domain) (max by (instance, domain) ("
    "libvirt_domain_info_virtual_cpus{instance=${instance}}) > 0)"
)
DEFAULT_RAM_QUERY = (
    "libvirt_domain_memory_stats_used_percent{instance=${instance}}"
    " and on (instance, domain) "
    "(libvirt_domain_memory_stats_available_bytes{instance=${instance}} > 0)"
)
VM_QUERIES = {
    "vcpus": "libvirt_domain_info_virtual_cpus{instance=${instance}}",
    "ram_capacity_bytes": "libvirt_domain_info_maximum_memory_bytes{instance=${instance}}",
}


@pydantic.dataclasses.dataclass
class WhitecloudProviderAuthConfig:
    """
    Whitecloud authentication configuration.
    """
    token_endpoint: str = dataclasses.field(
        metadata={
            "required": True,
            "description": "Keystone API endpoint URL",
        }
    )

    username: str = dataclasses.field(
        metadata={
            "required": True,
            "description": "keystone admin username",
        }
    )

    password: str = dataclasses.field(
        metadata={
            "required": True,
            "description": "keystone admin password",
            "sensitive": True,
        }
    )

    topology_helper_url: str = dataclasses.field(
        default="",
        metadata={
            "required": False,
            "description": "Topology Helper API endpoint URL",
            "hint": (
                "Optional. Enter the full URL ending in /api/v1/data. "
                "Use HTTPS when available."
            ),
        },
    )
    topology_helper_username: str = dataclasses.field(
        default="",
        metadata={
            "required": False,
            "description": "Topology Helper API username",
            "hint": "Optional. Set with the Topology Helper password for Basic Auth.",
        },
    )
    topology_helper_password: str = dataclasses.field(
        default="",
        metadata={
            "required": False,
            "description": "Topology Helper API password",
            "sensitive": True,
        },
    )
    metrics_url: str = dataclasses.field(
        default="",
        metadata={
            "required": False,
            "description": "Prometheus-compatible API URL (Prometheus or Thanos)",
            "hint": "Optional. Leave empty to collect topology without VM or traffic metrics.",
        },
    )
    metrics_username: str = dataclasses.field(
        default="",
        metadata={
            "required": False,
            "description": "Metrics API username",
            "hint": "Optional. Set with the metrics password for Basic Auth over HTTPS.",
        },
    )
    metrics_password: str = dataclasses.field(
        default="",
        metadata={
            "required": False,
            "description": "Metrics API password",
            "sensitive": True,
            "hint": "Optional. Set with the metrics username for Basic Auth over HTTPS.",
        },
    )
    hypervisor_ips: str = dataclasses.field(
        default="",
        metadata={
            "required": False,
            "description": "Fallback hypervisor names and exporter IPs (JSON)",
            "hint": 'Optional. Used when discovery cannot match a hypervisor. Example: {"compute-test-1": "192.0.2.10"}.',
        },
    )
    rx_query: str = dataclasses.field(
        default=DEFAULT_RX_QUERY,
        metadata={
            "required": False,
            "description": "Received traffic query (result in bits per second)",
            "hint": "Keep ${instance}, [${window}], the instance result label and the configured VM/interface result labels.",
        },
    )
    tx_query: str = dataclasses.field(
        default=DEFAULT_TX_QUERY,
        metadata={
            "required": False,
            "description": "Transmitted traffic query (result in bits per second)",
            "hint": "Keep ${instance}, [${window}], the instance result label and the configured VM/interface result labels.",
        },
    )
    cpu_query: str = dataclasses.field(
        default=DEFAULT_CPU_QUERY,
        metadata={
            "required": False,
            "description": "VM CPU usage query (percent of assigned vCPUs)",
            "hint": "Keep ${instance}, [${window}], the instance result label and the configured VM result label. Normalize CPU usage across all assigned vCPUs.",
        },
    )
    ram_query: str = dataclasses.field(
        default=DEFAULT_RAM_QUERY,
        metadata={
            "required": False,
            "description": "VM RAM usage query (percent)",
            "hint": "Keep ${instance}, the instance result label and the configured VM result label. Exclude unavailable guest memory statistics.",
        },
    )
    domain_label: str = dataclasses.field(
        default="domain",
        metadata={
            "required": False,
            "description": "VM identity label in query results",
            "hint": "Defaults to domain. Its value must match Nova's OS-EXT-SRV-ATTR:instance_name in traffic, CPU and RAM query results.",
        },
    )
    interface_label: str = dataclasses.field(
        default="target_device",
        metadata={
            "required": False,
            "description": "Virtual interface label in query results",
            "hint": "Defaults to target_device. Its value must contain tap or vhu plus the first 11 characters of the Neutron port ID in traffic query results.",
        },
    )


class WhitecloudProvider(BaseTopologyProvider, ProviderHealthMixin):

    PROVIDER_DISPLAY_NAME = "Whitecloud"
    PROVIDER_CATEGORY = ["Monitoring"]
    PROVIDER_TAGS = ["data"]
    PROVIDER_SCOPES = []

    def __init__(
        self, context_manager: ContextManager, provider_id: str, config: ProviderConfig
    ):
        super().__init__(context_manager, provider_id, config)

    def validate_config(self):
        self.authentication_config = WhitecloudProviderAuthConfig(
            **self.config.authentication
        )

        self.topology_helper: TopologyHelperClient | None = None
        if self.authentication_config.topology_helper_url.strip():
            self.topology_helper = TopologyHelperClient(
                self.authentication_config.topology_helper_url,
                self.authentication_config.topology_helper_username,
                self.authentication_config.topology_helper_password,
            )

        self.metrics_client = None
        self.hypervisor_ips = {}
        if not self.authentication_config.metrics_url.strip():
            return
        self.metrics_client = MetricsClient(
            self.authentication_config.metrics_url,
            self.authentication_config.metrics_username,
            self.authentication_config.metrics_password,
        )
        try:
            mapping = json.loads(
                self.authentication_config.hypervisor_ips.strip() or "{}"
            )
            if not isinstance(mapping, dict):
                raise ValueError
            for name, address in mapping.items():
                if (
                    not isinstance(name, str)
                    or not name.strip()
                    or not isinstance(address, str)
                ):
                    raise ValueError
                self.hypervisor_ips[name.strip()] = str(
                    ipaddress.ip_address(address.strip())
                )
        except (ValueError, TypeError):
            raise ValueError(
                'Hypervisor IPs must be a JSON object such as {"compute-test-1": "192.0.2.10"}'
            ) from None
        for name, default in (
            ("domain_label", "domain"),
            ("interface_label", "target_device"),
        ):
            label = getattr(self.authentication_config, name).strip() or default
            setattr(self.authentication_config, name, label)
        identity_labels = {
            self.authentication_config.domain_label,
            self.authentication_config.interface_label,
            "instance",
        }
        if len(identity_labels) != 3:
            raise ValueError(
                "domain_label and interface_label must be different from each other and from instance"
            )
        for name, default in (
            ("rx_query", DEFAULT_RX_QUERY),
            ("tx_query", DEFAULT_TX_QUERY),
            ("cpu_query", DEFAULT_CPU_QUERY),
            ("ram_query", DEFAULT_RAM_QUERY),
        ):
            template = getattr(self.authentication_config, name).strip() or default
            if "${instance}" not in template or (
                name != "ram_query" and "[${window}]" not in template
            ):
                raise ValueError(
                    f"{name} must contain the required instance/window placeholders"
                )
            setattr(self.authentication_config, name, template)

    def _get_physical_hosts(
        self, hypervisor_names: set[str]
    ) -> dict[str, InventoryEntry]:
        """Keep the Nova topology usable if the optional helper cannot respond."""
        if self.topology_helper is None or not hypervisor_names:
            return {}

        try:
            hosts = self.topology_helper.get_hosts(hypervisor_names)
        except requests.HTTPError as error:
            self.logger.warning(
                "Topology Helper returned HTTP %s; using OpenStack topology",
                error.response.status_code,
            )
            return {}
        except (requests.RequestException, ValueError) as error:
            self.logger.warning(
                "Topology Helper unavailable (%s); using OpenStack topology",
                type(error).__name__,
            )
            return {}

        if not hosts:
            self.logger.warning("Topology Helper returned no hosts matching Nova")
        return hosts

    def _resolve_exporter_instances(self, hypervisors, evaluated_at):
        if self.metrics_client is None:
            return {}

        instances = {
            name: libvirt_instance(ipaddress.ip_address(address))
            for name, address in self.hypervisor_ips.items()
        }
        names = {hypervisor["hypervisor_hostname"] for hypervisor in hypervisors}
        if names:
            try:
                instances.update(
                    self.metrics_client.discover_exporters(names, evaluated_at)
                )
            except (requests.RequestException, ValueError, TypeError):
                self.logger.warning(
                    "Metrics discovery unavailable; using configured hypervisor IPs"
                )
        return instances

    def _collect_port_traffic(self, servers, ports, exporter_instances, evaluated_at):
        """Read RX/TX once per hypervisor and enrich only ports of the selected VMs."""
        if not exporter_instances:
            return {}
        servers_by_id = {server["id"]: server for server in servers}
        groups = {}
        for port in ports:
            server = servers_by_id.get(port.get("device_id"))
            if not server:
                continue
            host = port.get("binding:host_id") or server.get(
                "OS-EXT-SRV-ATTR:hypervisor_hostname"
            )
            domain = server.get("OS-EXT-SRV-ATTR:instance_name")
            if host in exporter_instances and isinstance(domain, str) and domain:
                groups.setdefault(host, []).append((port, domain))

        traffic = {}
        key_labels = (
            self.authentication_config.domain_label,
            self.authentication_config.interface_label,
        )
        for host, host_ports in groups.items():
            exporter_instance = exporter_instances[host]
            directions = {}
            for direction in ("rx", "tx"):
                try:
                    directions[direction] = self.metrics_client.query_exporter(
                        getattr(self.authentication_config, f"{direction}_query"),
                        exporter_instance,
                        evaluated_at,
                        key_labels,
                    )
                except (requests.RequestException, ValueError, TypeError):
                    # A metrics outage must not prevent the OpenStack topology pull.
                    self.logger.warning(
                        "Traffic query unavailable for %s (%s)", host, direction
                    )
                    directions[direction] = {}
            keys = set(directions["rx"]) | set(directions["tx"])
            for port, domain in host_ports:
                prefix = port["id"][:11]
                candidates = [
                    key
                    for key in keys
                    if key[0] == domain and key[1] in (f"tap{prefix}", f"vhu{prefix}")
                ]
                # Do not choose arbitrarily between tap/vhu or colliding short IDs.
                if len(candidates) != 1:
                    continue
                key = candidates[0]
                if (
                    sum(
                        1
                        for p, d in host_ports
                        if d == domain and p["id"][:11] == prefix
                    )
                    != 1
                ):
                    continue
                values = {
                    direction: directions[direction][key]
                    for direction in ("rx", "tx")
                    if key in directions[direction]
                }
                if values:
                    traffic[port["id"]] = {
                        **values,
                        "updated_at": evaluated_at.isoformat(),
                    }
        return traffic

    @staticmethod
    def _traffic_description(traffic):
        if not traffic:
            return ""
        return traffic_description(
            traffic.get("rx"), traffic.get("tx"), traffic["updated_at"]
        )

    def _collect_vm_metrics(self, servers, ports, exporter_instances, evaluated_at):
        """Read once per host/metric and match Nova's libvirt domain, never VM names."""
        if not exporter_instances:
            return {}
        port_hosts = {}
        for port in ports:
            if port.get("binding:host_id"):
                port_hosts.setdefault(port.get("device_id"), set()).add(
                    port["binding:host_id"]
                )
        groups = {}
        for server in servers:
            host = server.get("OS-EXT-SRV-ATTR:hypervisor_hostname")
            if not host:
                hosts = port_hosts.get(server["id"], set())
                host = next(iter(hosts)) if len(hosts) == 1 else None
            domain = server.get("OS-EXT-SRV-ATTR:instance_name")
            if host in exporter_instances and isinstance(domain, str) and domain:
                groups.setdefault(host, []).append((server, domain))

        metrics = {}
        for host, host_servers in groups.items():
            exporter_instance = exporter_instances[host]
            samples = {}
            queries = {
                "cpu_percent": self.authentication_config.cpu_query,
                "ram_percent": self.authentication_config.ram_query,
                **VM_QUERIES,
            }
            for name, query in queries.items():
                # Capacity queries return libvirt's native domain label.
                domain_label = (
                    "domain"
                    if name in VM_QUERIES
                    else self.authentication_config.domain_label
                )
                try:
                    samples[name] = self.metrics_client.query_exporter(
                        query, exporter_instance, evaluated_at, key_labels=(domain_label,)
                    )
                except (requests.RequestException, ValueError, TypeError):
                    self.logger.warning(
                        "VM metrics query unavailable for %s (%s)", host, name
                    )
                    samples[name] = {}
            for server, domain in host_servers:
                if sum(d == domain for _, d in host_servers) != 1:
                    continue
                values = {}
                for name in queries:
                    value = samples[name].get((domain,))
                    if value is None:
                        continue
                    if name in ("cpu_percent", "ram_percent"):
                        # Stopped VMs may expose zero usage despite unavailable guest stats.
                        if server.get("status") != "ACTIVE" or value > 100:
                            continue
                    elif value <= 0 or (name == "vcpus" and not value.is_integer()):
                        continue
                    values[name] = value
                if values:
                    metrics[server["id"]] = {
                        **values,
                        "updated_at": evaluated_at.isoformat(),
                    }
        return metrics

    @staticmethod
    def _vm_metrics_description(metrics):
        if not metrics:
            return ""
        labels = {
            "cpu_percent": "VM CPU percent",
            "ram_percent": "VM RAM percent",
            "vcpus": "VM vCPUs",
            "ram_capacity_bytes": "VM RAM capacity bytes",
        }
        fields = [
            f"{label}: {metrics[key]:.15g}"
            for key, label in labels.items()
            if key in metrics
        ]
        fields.extend(
            (
                f"VM metrics window: {TRAFFIC_WINDOW}",
                f"VM metrics updated at: {metrics['updated_at']}",
            )
        )
        return " | " + " | ".join(fields)

    def _get_os_endpoint(self):
        parsed = urlsplit(self.authentication_config.token_endpoint)
        return f"{parsed.scheme}://{parsed.hostname}"

    def dispose(self):
        """
        Cleanup any resources when provider is disposed.

        This is an abstract method that MUST be implemented, even if it just passes.
        """
        pass

    def _query(self, query="", timeframe="", query_type="", **kwargs: dict):
       pass

    def get_auth_token(self):
        body = {
            "auth": {
            "identity": {
                "methods": ["password"],
                "password": {
                "user": {
                    "domain": { "name": "Default" },
                    "name": "admin",
                    "password": self.authentication_config.password
                }
                }
            },
            "scope": {
                "project": {
                "domain": { "name": "Default" },
                "name": self.authentication_config.username
                }
            }
            }
        }
        response = requests.post(url=f"{self.authentication_config.token_endpoint}/v3/auth/tokens", json=body)
        self.logger.info(f"Request to endpoint {self.authentication_config.token_endpoint} : {response}")
        token = response.headers.get('x-subject-token', '')
        return token

    def _openstack_api_get(self, url):
        auth_token = self.get_auth_token()
        response = requests.get(url, headers={"X-Auth-Token":auth_token})
        if not response:
            raise Exception(f"Error in request to URL: {url}: {response}")
        return response.json()

    def _get_vms(self):
        self.logger.info(f"Querying servers from openstack")
        response = self._openstack_api_get(f"{self._get_os_endpoint()}:8774/v2.1/servers/detail")
        vms = response.get('servers', [])
        self.logger.info(f"Servers {vms}")
        return vms

    def _get_hypervisors(self):
        self.logger.info(f"Querying Hypervisors from openstack")
        response = self._openstack_api_get(f"{self._get_os_endpoint()}:8774/v2.1/os-hypervisors")
        vms = response.get('hypervisors', [])
        self.logger.info(f"Hypervisors {vms}")
        return vms

    def _get_vm_ports(self):
        self.logger.info(f"Querying Ports from openstack")
        response = self._openstack_api_get(f"{self._get_os_endpoint()}:9696/v2.0/ports?device_owner=compute:nova")
        ports = response.get('ports', [])
        self.logger.info(f"Ports {ports}")

        return ports

    def _build_server_dependencies(self, server, raw_services):

        networks = server.get('addresses', {})
        server_dependencies = {}

        for ip_group in networks.values():
            for port_data in ip_group:
                if 'addr' in port_data:
                    ip = port_data.get('addr')
                    if not ip:
                        continue
                    raw_port = raw_services.get(ip)
                    if not raw_port or 'id' not in raw_port:
                        continue
                    server_dependencies[raw_port['id']] = 'connected_to'

        return server_dependencies
    
    def _build_port_dependencies(self, port, hypervisors):
        port_dependencies = {}
        
        existing_hypervisor = next(
            (h for h in hypervisors
            if h['hypervisor_hostname'] == port.get('binding:host_id')),
            None
        )
        if existing_hypervisor:
            port_dependencies[existing_hypervisor['hypervisor_hostname']] = 'connected_to'
        return port_dependencies

    def pull_topology(self) -> tuple[list[TopologyServiceInDto], dict]:

        services: dict[str, TopologyServiceInDto] = {}
        servers = self._get_vms()
        hypervisors = self._get_hypervisors()
        ports = self._get_vm_ports()
        
        # Keep only ports that belong to the retrieved VMs.
        server_ids = {server["id"] for server in servers}

        ports = [
            port
            for port in ports
            if port.get("device_id") in server_ids
        ]

        evaluated_at = datetime.datetime.now(datetime.timezone.utc)
        exporter_instances = self._resolve_exporter_instances(hypervisors, evaluated_at)
        port_traffic = self._collect_port_traffic(
            servers, ports, exporter_instances, evaluated_at
        )
        vm_metrics = self._collect_vm_metrics(
            servers, ports, exporter_instances, evaluated_at
        )

        for hypervisor in hypervisors:
            service = TopologyServiceInDto(
                    source_provider_id=self.provider_id,
                    category='hypervisor',
                    display_name=f"{hypervisor['hypervisor_hostname']}",
                    service=f"{hypervisor['hypervisor_hostname']}",
                    description=(
                        f"Hypervisor ID: {hypervisor['id']} | "
                        f"Name: {hypervisor['hypervisor_hostname']} | "
                        f"State: {hypervisor['state']} | "
                        f"Status: {hypervisor['status']}"
                    ),
                    environment='environment',
                )
            services[hypervisor['hypervisor_hostname']] = service

        for port in ports:
            port_deps= self._build_port_dependencies(port, hypervisors)
            service = TopologyServiceInDto(
                    source_provider_id=self.provider_id,
                    category='port',
                    display_name=f"{port['name']}",
                    service=f"{port['id']}",
                    description=(
                        f"Port ID: {port['id']} | "
                        f"Name: {port['name']} | "
                        f"Status: {port['status']} | "
                        f"MAC Address: {port['mac_address']} | "
                        f"IP Address: {port['fixed_ips'][0]['ip_address'] if port['fixed_ips'] else 'N/A'}"
                        + self._traffic_description(port_traffic.get(port["id"]))
                    ),
                    environment='environment',
                    dependencies=port_deps,
                )
            services[port['id']] = service

        servers_dependencies = {p['fixed_ips'][0]['ip_address']: p for p in ports} 

        for server in servers:
            deps = self._build_server_dependencies(server, servers_dependencies)
            service = TopologyServiceInDto(
                    source_provider_id=self.provider_id,
                    category='instance',
                    display_name=server['name'],
                    service=f"{server['id']}",
                    environment='environment',
                    description=(
                        f"Instance ID: {server['id']} | "
                        f"Name: {server['name']} | "
                        f"Status: {server['status']} | "
                        f"Project ID: {server['tenant_id']}"
                        + self._vm_metrics_description(vm_metrics.get(server["id"]))
                    ),
                    dependencies=deps
                )

            services[service.service] = service

        hypervisor_names = {
            hypervisor["hypervisor_hostname"] for hypervisor in hypervisors
        }
        physical_hosts = self._get_physical_hosts(hypervisor_names)
        physical_ports = add_physical_topology(services, physical_hosts)
        if self.metrics_client is not None:
            enrich_physical_ports(
                self.metrics_client, physical_ports, evaluated_at, self.logger
            )

        return list(services.values()), {}
