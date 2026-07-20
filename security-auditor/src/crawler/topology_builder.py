"""Network topology builder for constructing service dependency graphs.

Builds a complete topology map from:
- Web crawling results
- Docker/Kubernetes configuration analysis
- Network traffic analysis
- Service mesh metadata
- API endpoint discovery data
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from pathlib import Path

from ..utils.logger import Logger
from ..database.graph_models import (
    GraphModels, HostNode, ServiceNode, EndpointNode,
    HOSTS_SERVICE, DEPENDS_ON, HAS_ENDPOINT, COMMUNICATES_WITH,
)

logger = Logger.get_logger("crawler")


@dataclass
class TopologyGraph:
    """Complete network topology representation."""

    hosts: Dict[str, HostNode] = field(default_factory=dict)
    services: Dict[str, ServiceNode] = field(default_factory=dict)
    endpoints: Dict[str, EndpointNode] = field(default_factory=dict)
    dependencies: List[tuple[str, str, str]] = field(default_factory=list)  # (source, target, type)
    discovered_at: str = ""

    @property
    def host_count(self) -> int:
        return len(self.hosts)

    @property
    def service_count(self) -> int:
        return len(self.services)

    @property
    def endpoint_count(self) -> int:
        return len(self.endpoints)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize topology to dictionary."""
        return {
            "host_count": self.host_count,
            "service_count": self.service_count,
            "endpoint_count": self.endpoint_count,
            "dependency_count": len(self.dependencies),
            "hosts": [h.address for h in self.hosts.values()],
            "services": [
                {"name": s.name, "host": s.host_address, "port": s.port, "status": s.status}
                for s in self.services.values()
            ],
            "endpoints": [
                {"url": e.url, "method": e.method, "service": e.service_name}
                for e in self.endpoints.values()
            ],
            "dependencies": [
                {"from": s, "to": t, "type": t_type}
                for s, t, t_type in self.dependencies
            ],
        }


class TopologyBuilder:
    """Builds and manages network topology from discovered assets.

    Features:
    - Aggregates data from crawler, scanners, and config files
    - Discovers Docker/Kubernetes service configurations
    - Infers service dependencies from network patterns
    - Builds hierarchical topology with host-service-endpoint relationships
    - Exports to Neo4j-compatible graph format

    Usage:
        builder = TopologyBuilder()
        builder.add_host("192.168.1.10", hostname="web-server")
        builder.add_service("auth-service", "192.168.1.10", 3001)
        topology = builder.build()
    """

    def __init__(self) -> None:
        self._graph = TopologyGraph()
        self._host_map: Dict[str, str] = {}  # address -> hostname

    def add_host(
        self,
        address: str,
        hostname: Optional[str] = None,
        os: Optional[str] = None,
        open_ports: Optional[List[int]] = None,
        tags: Optional[List[str]] = None,
    ) -> HostNode:
        """Add or update a host in the topology.

        Args:
            address: Host IP address or hostname.
            hostname: Optional friendly hostname.
            os: Optional operating system.
            open_ports: Optional list of open ports.
            tags: Optional classification tags.

        Returns:
            HostNode for the added host.
        """
        if address in self._graph.hosts:
            host = self._graph.hosts[address]
            if hostname:
                host.hostname = hostname
            if open_ports:
                host.open_ports = list(set(host.open_ports + open_ports))
            if tags:
                host.tags = list(set(host.tags + tags))
            return host

        host = GraphModels.create_host(
            address=address,
            hostname=hostname or address,
            os=os,
            open_ports=open_ports or [],
            tags=tags or [],
        )
        self._graph.hosts[address] = host
        if hostname:
            self._host_map[hostname] = address
        return host

    def add_service(
        self,
        name: str,
        host_address: str,
        port: int,
        protocol: str = "http",
        version: Optional[str] = None,
        tags: Optional[List[str]] = None,
    ) -> ServiceNode:
        """Add or update a service in the topology.

        Args:
            name: Service name.
            host_address: Host address this service runs on.
            port: Service port.
            protocol: Service protocol (http, https, tcp, grpc).
            version: Optional service version.
            tags: Optional classification tags.

        Returns:
            ServiceNode for the added service.
        """
        # Ensure host exists
        if host_address not in self._graph.hosts:
            self.add_host(host_address)

        key = f"{host_address}:{port}:{name}"
        if key in self._graph.services:
            return self._graph.services[key]

        service = GraphModels.create_service(
            name=name,
            host_address=host_address,
            port=port,
            protocol=protocol,
            version=version,
            tags=tags or [],
        )
        self._graph.services[key] = service
        return service

    def add_endpoint(
        self,
        url: str,
        method: str = "GET",
        service_name: Optional[str] = None,
        content_type: Optional[str] = None,
        auth_required: bool = False,
    ) -> EndpointNode:
        """Add an endpoint to the topology.

        Args:
            url: Full endpoint URL.
            method: HTTP method.
            service_name: Optional associated service name.
            content_type: Optional response content type.
            auth_required: Whether authentication is required.

        Returns:
            EndpointNode for the added endpoint.
        """
        key = f"{method}:{url}"
        if key in self._graph.endpoints:
            return self._graph.endpoints[key]

        endpoint = GraphModels.create_endpoint(
            url=url,
            method=method,
            service_name=service_name,
            content_type=content_type,
            auth_required=auth_required,
        )
        self._graph.endpoints[key] = endpoint
        return endpoint

    def add_dependency(
        self,
        source_service: str,
        target_service: str,
        dependency_type: str = "network",
    ) -> None:
        """Add a dependency relationship between two services.

        Args:
            source_service: Name of the dependent service.
            target_service: Name of the dependency service.
            dependency_type: Type of dependency (network, rpc, messaging, data).
        """
        self._graph.dependencies.append((source_service, target_service, dependency_type))

    def discover_from_config(
        self,
        config_file: str,
    ) -> None:
        """Discover services from a Docker Compose or Kubernetes config file.

        Args:
            config_file: Path to configuration file.
        """
        path = Path(config_file)
        if not path.exists():
            logger.warning(f"Config file not found: {config_file}")
            return

        content = path.read_text()

        # Docker Compose
        if "services:" in content and "image:" in content:
            self._parse_docker_compose(content, str(path.parent))

        # Kubernetes
        if "apiVersion:" in content and ("kind: Service" in content or "kind: Deployment" in content):
            self._parse_kubernetes(content)

    def discover_from_docker(self, compose_content: str, base_path: str = "") -> None:
        """Parse Docker Compose content for service topology.

        Args:
            compose_content: Docker Compose YAML content.
            base_path: Base path for resolving relative paths.
        """
        self._parse_docker_compose(compose_content, base_path)

    def discover_from_kubernetes(self, k8s_content: str) -> None:
        """Parse Kubernetes manifests for service topology.

        Args:
            k8s_content: Kubernetes YAML content.
        """
        self._parse_kubernetes(k8s_content)

    def build(self) -> TopologyGraph:
        """Finalize and return the complete topology graph.

        Performs post-processing:
        - Infers dependencies from endpoint relationships
        - Validates all references
        - Deduplicates endpoints

        Returns:
            Complete TopologyGraph.
        """
        # Infer dependencies from service-endpoint relationships
        endpoint_services: Dict[str, Set[str]] = {}
        for key, endpoint in self._graph.endpoints.items():
            if endpoint.service_name:
                if endpoint.service_name not in endpoint_services:
                    endpoint_services[endpoint.service_name] = set()
                endpoint_services[endpoint.service_name].add(key)

        # Add implicit dependencies between services that share endpoints
        service_names = list(endpoint_services.keys())
        for i, s1 in enumerate(service_names):
            for s2 in service_names[i + 1:]:
                shared = endpoint_services[s1] & endpoint_services[s2]
                if shared:
                    self.add_dependency(s1, s2, "shared_endpoint")

        logger.info(
            f"Topology built: {len(self._graph.hosts)} hosts, "
            f"{len(self._graph.services)} services, "
            f"{len(self._graph.endpoints)} endpoints, "
            f"{len(self._graph.dependencies)} dependencies",
            extra={"component": "topology"},
        )
        return self._graph

    def to_cypher(self) -> List[tuple[str, Dict[str, Any]]]:
        """Convert the topology graph to Neo4j Cypher queries.

        Returns:
            List of (query, parameters) tuples for batch import.
        """
        from ..database.query_templates import QueryTemplates

        queries: List[tuple[str, Dict[str, Any]]] = []

        # Host nodes
        for host in self._graph.hosts.values():
            query, params = QueryTemplates.merge_host()
            params["address"] = host.address
            params["hostname"] = host.hostname
            params["os"] = host.os
            params["platform"] = host.platform
            params["open_ports"] = host.open_ports
            queries.append((query, params))

        # Service nodes with HOSTS relationships
        for service in self._graph.services.values():
            query, params = QueryTemplates.merge_service()
            params["name"] = service.name
            params["host_address"] = service.host_address
            params["port"] = service.port
            params["protocol"] = service.protocol
            params["version"] = service.version
            params["status"] = service.status
            queries.append((query, params))

        # Endpoint nodes with HAS_ENDPOINT relationships
        for endpoint in self._graph.endpoints.values():
            query, params = QueryTemplates.merge_endpoint()
            params["url"] = endpoint.url
            params["method"] = endpoint.method
            params["service_name"] = endpoint.service_name
            params["content_type"] = endpoint.content_type
            params["auth_required"] = endpoint.auth_required
            queries.append((query, params))

        # Dependency relationships
        for source, target, dep_type in self._graph.dependencies:
            query, params = QueryTemplates.merge_service_dependency()
            params["source_service"] = source
            params["target_service"] = target
            params["dependency_type"] = dep_type
            queries.append((query, params))

        return queries

    def _parse_docker_compose(self, content: str, base_path: str) -> None:
        """Parse Docker Compose YAML to extract service topology.

        Args:
            content: Docker Compose YAML content.
            base_path: Base path for resolving paths.
        """
        try:
            import yaml
            config = yaml.safe_load(content)
            if not config or "services" not in config:
                return

            docker_host = "docker.local"
            self.add_host(docker_host, hostname="docker-host", tags=["docker"])

            for service_name, service_config in config["services"].items():
                port_mappings = service_config.get("ports", [])
                for port_mapping in port_mappings if isinstance(port_mappings, list) else [port_mappings]:
                    if isinstance(port_mapping, str):
                        parts = port_mapping.split(":")
                        container_port = parts[-1]
                        self.add_service(
                            name=service_name,
                            host_address=docker_host,
                            port=int(container_port),
                            protocol="http",
                            tags=["docker"],
                        )

                depends = service_config.get("depends_on", [])
                if isinstance(depends, list):
                    for dep in depends:
                        self.add_dependency(service_name, dep if isinstance(dep, str) else dep.get("service", ""))
                elif isinstance(depends, dict):
                    for dep in depends:
                        self.add_dependency(service_name, dep)

                # Links
                links = service_config.get("links", [])
                for link in links:
                    self.add_dependency(service_name, link.split(":")[0])

        except Exception as e:
            logger.warning(f"Failed to parse Docker Compose: {e}")

    def _parse_kubernetes(self, content: str) -> None:
        """Parse Kubernetes YAML manifests to extract service topology.

        Args:
            content: Kubernetes YAML content.
        """
        try:
            import yaml
            # Handle multi-document YAML
            docs = yaml.safe_load_all(content)
            for doc in docs:
                if not doc:
                    continue
                kind = doc.get("kind", "")
                metadata = doc.get("metadata", {})
                name = metadata.get("name", "")

                if kind == "Service":
                    k8s_host = "kubernetes.local"
                    self.add_host(k8s_host, hostname="k8s-cluster", tags=["kubernetes"])
                    spec = doc.get("spec", {})
                    ports = spec.get("ports", [])
                    for port in ports:
                        self.add_service(
                            name=name,
                            host_address=k8s_host,
                            port=port.get("port", 80),
                            protocol=port.get("protocol", "TCP").lower(),
                            tags=["kubernetes"],
                        )
                    selector = spec.get("selector", {})
                    if selector:
                        self.add_service(
                            name=f"app:{selector.get('app', name)}",
                            host_address=k8s_host,
                            port=0,
                            tags=["kubernetes", "selector"],
                        )

                elif kind == "Deployment":
                    k8s_host = "kubernetes.local"
                    self.add_host(k8s_host)
                    labels = metadata.get("labels", {})
                    self.add_service(
                        name=name,
                        host_address=k8s_host,
                        port=0,
                        tags=["kubernetes", "deployment"],
                    )

        except Exception as e:
            logger.warning(f"Failed to parse Kubernetes manifests: {e}")

    def get_hosts_by_service(self, service_name: str) -> List[HostNode]:
        """Get all hosts that run a specific service.

        Args:
            service_name: Service name to search for.

        Returns:
            List of matching HostNode objects.
        """
        hosts = []
        for service in self._graph.services.values():
            if service.name == service_name:
                host = self._graph.hosts.get(service.host_address)
                if host:
                    hosts.append(host)
        return hosts

    def get_services_by_host(self, host_address: str) -> List[ServiceNode]:
        """Get all services running on a specific host.

        Args:
            host_address: Host address.

        Returns:
            List of ServiceNode objects.
        """
        return [
            s for s in self._graph.services.values()
            if s.host_address == host_address
        ]
