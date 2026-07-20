"""Graph data models for the security auditing domain.

Defines node and relationship types used in the Neo4j graph database,
representing services, endpoints, vulnerabilities, findings, and their
interconnections within the audited topology.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone


# ─── Node Models ──────────────────────────────────────────────────

@dataclass
class HostNode:
    """Represents a host (server, container, device) in the topology."""

    address: str
    hostname: Optional[str] = None
    os: Optional[str] = None
    platform: Optional[str] = None
    open_ports: List[int] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return "Host"

    def to_properties(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "hostname": self.hostname,
            "os": self.os,
            "platform": self.platform,
            "open_ports": self.open_ports,
            "tags": self.tags,
            "discovered_at": self.discovered_at,
            "metadata": str(self.metadata),
        }


@dataclass
class ServiceNode:
    """Represents a microservice or application component in the topology."""

    name: str
    host_address: str
    port: int
    protocol: str = "http"
    version: Optional[str] = None
    status: str = "unknown"  # running, degraded, down, unknown
    dependencies: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return "Service"

    def to_properties(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "host_address": self.host_address,
            "port": self.port,
            "protocol": self.protocol,
            "version": self.version,
            "status": self.status,
            "dependencies": self.dependencies,
            "tags": self.tags,
            "discovered_at": self.discovered_at,
            "metadata": str(self.metadata),
        }


@dataclass
class EndpointNode:
    """Represents a specific API endpoint or route discovered during crawling."""

    url: str
    method: str = "GET"
    service_name: Optional[str] = None
    content_type: Optional[str] = None
    auth_required: bool = False
    parameters: List[str] = field(default_factory=list)
    response_status: Optional[int] = None
    response_size: Optional[int] = None
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return "Endpoint"

    def to_properties(self) -> Dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "service_name": self.service_name,
            "content_type": self.content_type,
            "auth_required": self.auth_required,
            "parameters": self.parameters,
            "response_status": self.response_status,
            "response_size": self.response_size,
            "discovered_at": self.discovered_at,
            "metadata": str(self.metadata),
        }


@dataclass
class VulnerabilityNode:
    """Represents a discovered vulnerability with its characteristics."""

    id: str
    title: str
    description: str
    severity: str  # critical, high, medium, low, info
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    owasp_category: Optional[str] = None
    cwe_id: Optional[str] = None
    affected_endpoint: Optional[str] = None
    affected_parameter: Optional[str] = None
    detection_method: str = "automated"
    confidence: float = 0.0  # 0.0 - 1.0
    proof_of_concept: Optional[str] = None
    remediation: Optional[str] = None
    status: str = "open"  # open, confirmed, false_positive, fixed, accepted
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return "Vulnerability"

    def to_properties(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "owasp_category": self.owasp_category,
            "cwe_id": self.cwe_id,
            "affected_endpoint": self.affected_endpoint,
            "affected_parameter": self.affected_parameter,
            "detection_method": self.detection_method,
            "confidence": self.confidence,
            "proof_of_concept": self.proof_of_concept,
            "remediation": self.remediation,
            "status": self.status,
            "discovered_at": self.discovered_at,
            "metadata": str(self.metadata),
        }


@dataclass
class PatchNode:
    """Represents a generated patch/fix for a vulnerability."""

    id: str
    vulnerability_id: str
    language: str
    original_code: str
    patched_code: str
    patch_type: str  # security_fix, config_change, dependency_update
    description: str
    test_code: Optional[str] = None
    pr_title: Optional[str] = None
    pr_description: Optional[str] = None
    status: str = "generated"  # generated, applied, verified, rejected
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def label(self) -> str:
        return "Patch"

    def to_properties(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "vulnerability_id": self.vulnerability_id,
            "language": self.language,
            "original_code": self.original_code,
            "patched_code": self.patched_code,
            "patch_type": self.patch_type,
            "description": self.description,
            "test_code": self.test_code,
            "pr_title": self.pr_title,
            "pr_description": self.pr_description,
            "status": self.status,
            "created_at": self.created_at,
            "metadata": str(self.metadata),
        }


# ─── Relationship Types ─────────────────────────────────────────

HOSTS_SERVICE = "HOSTS"
DEPENDS_ON = "DEPENDS_ON"
EXPOSES = "EXPOSES"
HAS_ENDPOINT = "HAS_ENDPOINT"
HAS_VULNERABILITY = "HAS_VULNERABILITY"
FIXED_BY = "FIXED_BY"
ATTACK_PATH = "ATTACK_PATH"
ACCESS_CONTROL = "ACCESS_CONTROL"
COMMUNICATES_WITH = "COMMUNICATES_WITH"


class GraphModels:
    """Factory methods for creating graph entities and relationships."""

    @staticmethod
    def create_host(address: str, **kwargs) -> HostNode:
        """Create a new Host node.

        Args:
            address: Host IP address or hostname.
            **kwargs: Additional HostNode fields.

        Returns:
            HostNode instance.
        """
        return HostNode(address=address, **kwargs)

    @staticmethod
    def create_service(name: str, host_address: str, port: int, **kwargs) -> ServiceNode:
        """Create a new Service node.

        Args:
            name: Service name.
            host_address: Host IP/address this service runs on.
            port: Service port number.
            **kwargs: Additional ServiceNode fields.

        Returns:
            ServiceNode instance.
        """
        return ServiceNode(name=name, host_address=host_address, port=port, **kwargs)

    @staticmethod
    def create_endpoint(url: str, **kwargs) -> EndpointNode:
        """Create a new Endpoint node.

        Args:
            url: Full endpoint URL.
            **kwargs: Additional EndpointNode fields.

        Returns:
            EndpointNode instance.
        """
        return EndpointNode(url=url, **kwargs)

    @staticmethod
    def create_vulnerability(
        vuln_id: str, title: str, description: str, severity: str, **kwargs
    ) -> VulnerabilityNode:
        """Create a new Vulnerability node.

        Args:
            vuln_id: Unique vulnerability identifier.
            title: Vulnerability title.
            description: Detailed description.
            severity: Severity level (critical, high, medium, low, info).
            **kwargs: Additional VulnerabilityNode fields.

        Returns:
            VulnerabilityNode instance.
        """
        return VulnerabilityNode(
            id=vuln_id, title=title, description=description, severity=severity, **kwargs
        )

    @staticmethod
    def create_patch(patch_id: str, vulnerability_id: str, language: str,
                     original_code: str, patched_code: str, **kwargs) -> PatchNode:
        """Create a new Patch node.

        Args:
            patch_id: Unique patch identifier.
            vulnerability_id: ID of the related vulnerability.
            language: Programming language of the patch.
            original_code: Original vulnerable code.
            patched_code: Fixed code.
            **kwargs: Additional PatchNode fields.

        Returns:
            PatchNode instance.
        """
        return PatchNode(
            id=patch_id,
            vulnerability_id=vulnerability_id,
            language=language,
            original_code=original_code,
            patched_code=patched_code,
            **kwargs,
        )
