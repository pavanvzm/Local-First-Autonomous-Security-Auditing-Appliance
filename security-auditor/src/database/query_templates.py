"""Cypher query templates for graph-based security analysis.

Provides pre-built, parameterized Cypher queries for:
- Service dependency mapping
- Access control vector analysis
- Attack path identification
- Vulnerability correlation
- Topology discovery
"""

from typing import Any, Dict, List, Optional


class QueryTemplates:
    """Collection of parameterized Cypher query templates.

    All queries use parameterized inputs (no f-strings) to prevent
    Cypher injection. Parameters are passed as dictionaries to
    Neo4jConnector.run_query().
    """

    # ─── Topology Discovery ──────────────────────────────────────

    @staticmethod
    def merge_host() -> tuple[str, Dict[str, Any]]:
        """Create or update a Host node.

        Returns:
            Tuple of (query, parameters).
        """
        return (
            """
            MERGE (h:Host {address: $address})
            SET h.hostname = COALESCE($hostname, h.hostname),
                h.os = COALESCE($os, h.os),
                h.platform = COALESCE($platform, h.platform),
                h.open_ports = COALESCE($open_ports, h.open_ports),
                h.tags = COALESCE($tags, h.tags),
                h.discovered_at = COALESCE($discovered_at, h.discovered_at),
                h.metadata = COALESCE($metadata, h.metadata)
            RETURN h
            """,
            {
                "address": "",
                "hostname": None,
                "os": None,
                "platform": None,
                "open_ports": [],
                "tags": [],
                "discovered_at": None,
                "metadata": None,
            },
        )

    @staticmethod
    def merge_service() -> tuple[str, Dict[str, Any]]:
        """Create or update a Service node.

        Returns:
            Tuple of (query, parameters).
        """
        return (
            """
            MERGE (s:Service {name: $name, host_address: $host_address, port: $port})
            SET s.protocol = COALESCE($protocol, s.protocol),
                s.version = COALESCE($version, s.version),
                s.status = COALESCE($status, s.status),
                s.tags = COALESCE($tags, s.tags)
            WITH s
            MATCH (h:Host {address: $host_address})
            MERGE (h)-[:HOSTS]->(s)
            RETURN s
            """,
            {
                "name": "",
                "host_address": "",
                "port": 0,
                "protocol": "http",
                "version": None,
                "status": "unknown",
                "tags": [],
            },
        )

    @staticmethod
    def merge_endpoint() -> tuple[str, Dict[str, Any]]:
        """Create or update an Endpoint node and link it to its service.

        Returns:
            Tuple of (query, parameters).
        """
        return (
            """
            MERGE (e:Endpoint {url: $url, method: $method})
            SET e.content_type = COALESCE($content_type, e.content_type),
                e.auth_required = COALESCE($auth_required, e.auth_required),
                e.parameters = COALESCE($parameters, e.parameters),
                e.response_status = COALESCE($response_status, e.response_status)
            WITH e
            MATCH (s:Service {name: $service_name})
            MERGE (s)-[:HAS_ENDPOINT]->(e)
            RETURN e
            """,
            {
                "url": "",
                "method": "GET",
                "service_name": "",
                "content_type": None,
                "auth_required": False,
                "parameters": [],
                "response_status": None,
            },
        )

    @staticmethod
    def merge_service_dependency() -> tuple[str, Dict[str, Any]]:
        """Create a dependency relationship between two services.

        Returns:
            Tuple of (query, parameters).
        """
        return (
            """
            MATCH (s1:Service {name: $source_service})
            MATCH (s2:Service {name: $target_service})
            MERGE (s1)-[:DEPENDS_ON {type: $dependency_type}]->(s2)
            """,
            {
                "source_service": "",
                "target_service": "",
                "dependency_type": "network",
            },
        )

    # ─── Vulnerability Management ────────────────────────────────

    @staticmethod
    def create_vulnerability() -> tuple[str, Dict[str, Any]]:
        """Create a Vulnerability node and link it to its affected endpoint.

        Returns:
            Tuple of (query, parameters).
        """
        return (
            """
            MERGE (v:Vulnerability {id: $id})
            SET v.title = $title,
                v.description = $description,
                v.severity = $severity,
                v.cvss_score = $cvss_score,
                v.cvss_vector = $cvss_vector,
                v.owasp_category = $owasp_category,
                v.cwe_id = $cwe_id,
                v.affected_parameter = $affected_parameter,
                v.detection_method = $detection_method,
                v.confidence = $confidence,
                v.proof_of_concept = $proof_of_concept,
                v.remediation = $remediation,
                v.status = $status,
                v.discovered_at = $discovered_at
            WITH v
            OPTIONAL MATCH (e:Endpoint {url: $affected_endpoint})
            FOREACH (_ IN CASE WHEN e IS NOT NULL THEN [1] ELSE [] END |
                MERGE (e)-[:HAS_VULNERABILITY]->(v)
            )
            RETURN v
            """,
            {
                "id": "",
                "title": "",
                "description": "",
                "severity": "medium",
                "cvss_score": None,
                "cvss_vector": None,
                "owasp_category": None,
                "cwe_id": None,
                "affected_endpoint": None,
                "affected_parameter": None,
                "detection_method": "automated",
                "confidence": 0.0,
                "proof_of_concept": None,
                "remediation": None,
                "status": "open",
                "discovered_at": None,
            },
        )

    @staticmethod
    def get_vulnerabilities_by_severity() -> tuple[str, Dict[str, Any]]:
        """Retrieve vulnerabilities filtered by minimum severity.

        Returns:
            Tuple of (query, parameters).
        """
        return (
            """
            MATCH (v:Vulnerability)
            WHERE v.severity IN $severities AND v.status = $status
            OPTIONAL MATCH (v)<-[:HAS_VULNERABILITY]-(e:Endpoint)
            OPTIONAL MATCH (e)<-[:HAS_ENDPOINT]-(s:Service)
            RETURN v, e.url AS endpoint_url, s.name AS service_name
            ORDER BY CASE v.severity
                WHEN 'critical' THEN 0
                WHEN 'high' THEN 1
                WHEN 'medium' THEN 2
                WHEN 'low' THEN 3
                ELSE 4
            END
            """,
            {"severities": ["critical", "high", "medium", "low"], "status": "open"},
        )

    @staticmethod
    def update_vulnerability_status() -> tuple[str, Dict[str, Any]]:
        """Update the status of a vulnerability.

        Returns:
            Tuple of (query, parameters).
        """
        return (
            """
            MATCH (v:Vulnerability {id: $id})
            SET v.status = $status
            RETURN v
            """,
            {"id": "", "status": "open"},
        )

    # ─── Attack Path Analysis ────────────────────────────────────

    @staticmethod
    def find_attack_paths() -> tuple[str, Dict[str, Any]]:
        """Find potential attack paths from a source to target service.

        Identifies paths through services, dependencies, and vulnerabilities.

        Returns:
            Tuple of (query, parameters).
        """
        return (
            """
            MATCH path = (source:Service {name: $source_service})
                -[:DEPENDS_ON|COMMUNICATES_WITH*1..5]-
                (target:Service {name: $target_service})
            OPTIONAL MATCH (target)-[:HAS_ENDPOINT]->(ep:Endpoint)
            OPTIONAL MATCH (ep)-[:HAS_VULNERABILITY]->(vuln:Vulnerability)
            WHERE vuln.status = 'open'
            RETURN path,
                   [node IN nodes(path) | labels(node)] AS node_types,
                   length(path) AS path_length,
                   collect(DISTINCT {endpoint: ep.url, vuln: vuln.title, severity: vuln.severity}) AS exposures
            ORDER BY path_length ASC
            """,
            {"source_service": "", "target_service": ""},
        )

    @staticmethod
    def find_exposed_endpoints() -> tuple[str, Dict[str, Any]]:
        """Find all endpoints with open vulnerabilities, grouped by service.

        Returns:
            Tuple of (query, parameters).
        """
        return (
            """
            MATCH (s:Service)-[:HAS_ENDPOINT]->(e:Endpoint)
            OPTIONAL MATCH (e)-[:HAS_VULNERABILITY]->(v:Vulnerability)
            WHERE v.status IN ['open', 'confirmed']
            WITH s, e, collect(v) AS vulns
            WHERE size(vulns) > 0
            RETURN s.name AS service_name,
                   e.url AS endpoint_url,
                   e.method AS method,
                   [v IN vulns | {id: v.id, title: v.title, severity: v.severity, confidence: v.confidence}] AS vulnerabilities
            ORDER BY s.name, e.url
            """,
            {},
        )

    # ─── Access Control Analysis ────────────────────────────────

    @staticmethod
    def analyze_access_control() -> tuple[str, Dict[str, Any]]:
        """Analyze access control vectors across the service graph.

        Identifies endpoints accessible from unauthorized paths.

        Returns:
            Tuple of (query, parameters).
        """
        return (
            """
            MATCH (s:Service)-[:HAS_ENDPOINT]->(e:Endpoint)
            WHERE e.auth_required = false
            OPTIONAL MATCH (s)-[:DEPENDS_ON]->(dependency:Service)
            RETURN s.name AS service_name,
                   e.url AS public_endpoint,
                   e.method AS method,
                   collect(DISTINCT dependency.name) AS dependencies
            ORDER BY s.name
            """,
            {},
        )

    @staticmethod
    def topology_summary() -> tuple[str, Dict[str, Any]]:
        """Get a summary of the entire graph topology.

        Returns:
            Tuple of (query, parameters).
        """
        return (
            """
            MATCH (h:Host)
            OPTIONAL MATCH (h)-[:HOSTS]->(s:Service)
            OPTIONAL MATCH (s)-[:HAS_ENDPOINT]->(e:Endpoint)
            OPTIONAL MATCH (e)-[:HAS_VULNERABILITY]->(v:Vulnerability)
            RETURN h.address AS host,
                   count(DISTINCT s) AS service_count,
                   count(DISTINCT e) AS endpoint_count,
                   count(DISTINCT v) AS vulnerability_count,
                   [vuln IN collect(DISTINCT {severity: v.severity, id: v.id}) WHERE vuln.id IS NOT NULL | vuln] AS vulnerabilities
            ORDER BY h.address
            """,
            {},
        )

    @staticmethod
    def create_patch() -> tuple[str, Dict[str, Any]]:
        """Create a Patch node and link it to its vulnerability.

        Returns:
            Tuple of (query, parameters).
        """
        return (
            """
            MATCH (v:Vulnerability {id: $vulnerability_id})
            CREATE (p:Patch {
                id: $id,
                vulnerability_id: $vulnerability_id,
                language: $language,
                original_code: $original_code,
                patched_code: $patched_code,
                patch_type: $patch_type,
                description: $description,
                test_code: $test_code,
                pr_title: $pr_title,
                pr_description: $pr_description,
                status: 'generated',
                created_at: $created_at
            })
            MERGE (v)-[:FIXED_BY]->(p)
            RETURN p
            """,
            {
                "id": "",
                "vulnerability_id": "",
                "language": "",
                "original_code": "",
                "patched_code": "",
                "patch_type": "security_fix",
                "description": "",
                "test_code": None,
                "pr_title": None,
                "pr_description": None,
                "created_at": None,
            },
        )
