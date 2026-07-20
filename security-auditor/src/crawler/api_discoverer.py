"""API endpoint discoverer for identifying service interfaces.

Discovers API endpoints through:
- Static analysis of API documentation (OpenAPI, Swagger, GraphQL)
- Pattern-based path guessing
- JavaScript source analysis
- Service mesh metadata inspection
"""

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse

from ..utils.logger import Logger

logger = Logger.get_logger("crawler")

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


@dataclass
class APIEndpoint:
    """Represents a discovered API endpoint."""

    path: str
    method: str = "GET"
    content_type: str = "application/json"
    auth_required: bool = False
    parameters: List[Dict[str, Any]] = field(default_factory=list)
    response_example: Optional[str] = None
    discovered_from: str = "pattern_guess"  # openapi, swagger, graphql, js_source, pattern


@dataclass
class APIEndpointGroup:
    """Group of related API endpoints for a service."""

    service_name: str
    base_url: str
    base_path: str
    endpoints: List[APIEndpoint] = field(default_factory=list)
    auth_type: Optional[str] = None
    api_spec_type: Optional[str] = None  # openapi, swagger, graphql


class APIDiscoverer:
    """Discovers API endpoints from various sources.

    Usage:
        discoverer = APIDiscoverer()
        endpoints = discoverer.discover_all("http://localhost:3000", html_content, scripts)
    """

    # Common API base paths to check
    COMMON_API_PATHS = [
        "/api",
        "/api/v1",
        "/api/v2",
        "/api/v3",
        "/rest",
        "/graphql",
        "/swagger.json",
        "/swagger/v1/swagger.json",
        "/api-docs",
        "/api-docs/v1",
        "/v1/api-docs",
        "/openapi.json",
        "/openapi/v1/openapi.json",
        "/.well-known/openapi.json",
        "/.well-known/ai-plugin.json",
        "/health",
        "/healthz",
        "/readyz",
        "/metrics",
        "/version",
        "/info",
    ]

    # Common API endpoint patterns
    COMMON_ENDPOINTS = [
        "/users", "/user", "/accounts", "/account",
        "/auth/login", "/auth/register", "/auth/logout", "/auth/token",
        "/auth/refresh", "/auth/verify", "/auth/reset-password",
        "/products", "/product", "/items", "/item",
        "/orders", "/order", "/checkout", "/cart",
        "/payments", "/payment", "/invoices", "/invoice",
        "/config", "/configuration", "/settings",
        "/search", "/query", "/suggest",
        "/upload", "/download", "/files", "/file",
        "/notifications", "/notification",
        "/admin", "/admin/api",
        "/webhook", "/webhooks", "/callback",
        "/logs", "/events", "/audit",
        "/roles", "/permissions", "/rbac",
        "/export", "/import", "/report", "/reports",
        "/status", "/ping", "/heartbeat",
    ]

    def __init__(self) -> None:
        self._endpoints: Dict[str, APIEndpointGroup] = {}
        self._session = requests.Session() if REQUESTS_AVAILABLE else None

    def discover_all(
        self,
        base_url: str,
        html_content: Optional[str] = None,
        scripts: Optional[List[str]] = None,
        js_content: Optional[Dict[str, str]] = None,
    ) -> APIEndpointGroup:
        """Run all discovery methods against a target.

        Args:
            base_url: Base URL of the target service.
            html_content: Optional page HTML for static analysis.
            scripts: Optional list of script URLs for analysis.
            js_content: Optional dictionary of JS file -> content.

        Returns:
            APIEndpointGroup with discovered endpoints.
        """
        parsed = urlparse(base_url)
        service_name = parsed.netloc.replace(".", "_")
        base_path = f"{parsed.scheme}://{parsed.netloc}"

        group = APIEndpointGroup(
            service_name=service_name,
            base_url=base_url,
            base_path=base_path,
        )

        # Check common API paths
        if REQUESTS_AVAILABLE:
            for api_path in self.COMMON_API_PATHS:
                endpoint = self._check_api_path(base_url, api_path)
                if endpoint:
                    group.endpoints.append(endpoint)

        # Parse OpenAPI/Swagger specs
        spec = self._parse_openapi_spec(base_url)
        if spec:
            group.api_spec_type = "openapi"
            for path, methods in spec.get("paths", {}).items():
                for method in methods:
                    group.endpoints.append(APIEndpoint(
                        path=urljoin(base_url, path),
                        method=method.upper(),
                        discovered_from="openapi",
                    ))

        # Parse GraphQL introspection
        gql_endpoints = self._detect_graphql(base_url)
        for ep in gql_endpoints:
            group.endpoints.append(ep)

        # Search HTML for endpoints
        if html_content:
            html_endpoints = self._from_html(html_content, base_url)
            group.endpoints.extend(html_endpoints)

        # Search JavaScript for endpoints
        if scripts:
            js_endpoints = self._from_scripts(scripts, base_url)
            group.endpoints.extend(js_endpoints)

        if js_content:
            for js_file, content in js_content.items():
                js_endpoints = self._from_js_content(content, base_url, js_file)
                group.endpoints.extend(js_endpoints)

        # Add common endpoints
        self._add_common_endpoints(group, base_url)

        # Deduplicate
        seen: Set[str] = set()
        unique_endpoints = []
        for ep in group.endpoints:
            key = f"{ep.method}:{ep.path}"
            if key not in seen:
                seen.add(key)
                unique_endpoints.append(ep)
        group.endpoints = unique_endpoints

        self._endpoints[base_url] = group
        logger.info(
            f"Discovered {len(group.endpoints)} API endpoints for {base_url}",
            extra={"component": "api_discoverer"},
        )
        return group

    def _check_api_path(self, base_url: str, api_path: str) -> Optional[APIEndpoint]:
        """Check if a common API path exists at the target.

        Args:
            base_url: Base URL.
            api_path: API path to check.

        Returns:
            APIEndpoint if found, None otherwise.
        """
        if not self._session:
            return None

        url = urljoin(base_url, api_path)
        try:
            response = self._session.get(
                url, timeout=5, allow_redirects=True,
                headers={"User-Agent": "SecurityAuditor/0.1.0"},
            )
            if 200 <= response.status_code < 500:
                content_type = response.headers.get("content-type", "")
                if any(t in content_type for t in ["json", "yaml", "text"]):
                    return APIEndpoint(
                        path=url,
                        method="GET",
                        content_type=content_type,
                        discovered_from="path_check",
                    )
        except (requests.RequestException, ValueError):
            pass
        return None

    def _parse_openapi_spec(self, base_url: str) -> Optional[Dict[str, Any]]:
        """Try to parse OpenAPI/Swagger specification from standard paths.

        Args:
            base_url: Base URL to check for OpenAPI specs.

        Returns:
            Parsed spec dictionary or None.
        """
        spec_paths = [
            "/openapi.json", "/swagger.json", "/api-docs",
            "/v1/api-docs", "/swagger/v1/swagger.json",
        ]
        for path in spec_paths:
            try:
                url = urljoin(base_url, path)
                response = requests.get(url, timeout=5)
                if response.status_code == 200:
                    spec = response.json()
                    if "openapi" in spec or "swagger" in spec:
                        logger.info(f"OpenAPI spec found: {url}")
                        return spec
            except (requests.RequestException, json.JSONDecodeError):
                continue
        return None

    def _detect_graphql(self, base_url: str) -> List[APIEndpoint]:
        """Detect GraphQL endpoints and attempt introspection.

        Args:
            base_url: Base URL to check.

        Returns:
            List of discovered GraphQL endpoints.
        """
        endpoints = []
        gql_paths = ["/graphql", "/graphql/v1", "/gql", "/query", "/api/graphql"]

        for path in gql_paths:
            url = urljoin(base_url, path)
            try:
                response = requests.post(
                    url,
                    json={"query": "{ __typename }"},
                    timeout=5,
                    headers={"Content-Type": "application/json"},
                )
                if response.status_code == 200 and "data" in response.json():
                    endpoints.append(APIEndpoint(
                        path=url,
                        method="POST",
                        content_type="application/json",
                        discovered_from="graphql",
                    ))
            except (requests.RequestException, json.JSONDecodeError):
                continue

        return endpoints

    def _from_html(self, html: str, base_url: str) -> List[APIEndpoint]:
        """Discover API endpoints from HTML content.

        Args:
            html: HTML content.
            base_url: Base URL for resolving relative paths.

        Returns:
            List of discovered endpoints.
        """
        endpoints = []
        patterns = [
            r'(?:action|href|data-api)=".*?(?:api|rest|v[0-9])[^"]*"',
            r'fetch\(\s*["\'](.*?api.*?)["\']',
            r'axios\.[a-z]+\(\s*["\'](.*?api.*?)["\']',
            r'\$\.(?:get|post|ajax)\(\s*["\'](.*?api.*?)["\']',
        ]
        for pattern in patterns:
            matches = re.findall(pattern, html, re.IGNORECASE)
            for match in matches:
                path = match.strip("\"'").split('"')[0] if '"' in match else match.strip("'")
                full_url = urljoin(base_url, path)
                if "api" in full_url.lower() or "/v" in full_url:
                    endpoints.append(APIEndpoint(
                        path=full_url,
                        discovered_from="html",
                    ))
        return endpoints

    def _from_scripts(self, scripts: List[str], base_url: str) -> List[APIEndpoint]:
        """Discover API endpoints from script source URLs.

        Args:
            scripts: List of script URLs.
            base_url: Base URL.

        Returns:
            List of discovered endpoints.
        """
        endpoints = []
        for script_url in scripts:
            full_url = urljoin(base_url, script_url)
            try:
                response = requests.get(full_url, timeout=5)
                if response.status_code == 200:
                    content = response.text
                    js_endpoints = self._from_js_content(content, base_url, script_url)
                    endpoints.extend(js_endpoints)
            except requests.RequestException:
                continue
        return endpoints

    @staticmethod
    def _from_js_content(content: str, base_url: str, source: str) -> List[APIEndpoint]:
        """Extract API endpoints from JavaScript source code.

        Args:
            content: JavaScript source content.
            base_url: Base URL for resolving paths.
            source: Source file name (for attribution).

        Returns:
            List of discovered endpoints.
        """
        endpoints = []
        patterns = [
            r'["\']/(?:api|rest|v[0-9])/[^"\'\\s]+',
            r'["\']https?://[^"\'\\s]*(?:api|rest)[^"\'\\s]*',
            r'fetch\(["\']([^"\'\\s]+)["\']',
            r'axios\.[a-z]+\(["\']([^"\'\\s]+)["\']',
            r'\$\.[a-z]+\(["\']([^"\'\\s]+)["\']',
            r'router\.[a-z]+\(["\']([^"\'\\s]+)["\']',
            r'endpoint:\s*["\']([^"\'\\s]+)["\']',
            r'url:\s*["\']([^"\'\\s]+)["\']',
        ]

        for pattern in patterns:
            matches = re.findall(pattern, content, re.IGNORECASE)
            for match in matches:
                path = match.strip("\"'")
                full_url = urljoin(base_url, path)
                endpoints.append(APIEndpoint(
                    path=full_url,
                    discovered_from=f"js_source:{source}",
                ))

        return endpoints

    @staticmethod
    def _add_common_endpoints(group: APIEndpointGroup, base_url: str) -> None:
        """Add commonly expected API endpoints for completeness.

        Args:
            group: APIEndpointGroup to extend.
            base_url: Base URL.
        """
        common_methods = ["GET", "POST", "PUT", "DELETE", "PATCH"]

        for endpoint_path in APIDiscoverer.COMMON_ENDPOINTS:
            url = urljoin(base_url, endpoint_path)
            # Add GET by default
            group.endpoints.append(APIEndpoint(
                path=url,
                method="GET",
                discovered_from="common_pattern",
            ))

        # Add common operations for CRUD endpoints
        crud_endpoints = ["/users", "/products", "/orders", "/items", "/accounts"]
        for ep in crud_endpoints:
            base = urljoin(base_url, ep)
            for method in ["POST", "PUT", "DELETE"]:
                group.endpoints.append(APIEndpoint(
                    path=base,
                    method=method,
                    discovered_from="common_pattern",
                ))
            # Individual resource
            group.endpoints.append(APIEndpoint(
                path=f"{base}/{{id}}",
                method="GET",
                discovered_from="common_pattern",
            ))

    def get_groups(self) -> Dict[str, APIEndpointGroup]:
        """Get all discovered API endpoint groups.

        Returns:
            Dictionary of base URL -> APIEndpointGroup.
        """
        return self._endpoints.copy()

    def summarize(self, base_url: str) -> Dict[str, Any]:
        """Get a summary of discovered endpoints for a target.

        Args:
            base_url: Target base URL.

        Returns:
            Summary dictionary.
        """
        group = self._endpoints.get(base_url)
        if not group:
            return {"base_url": base_url, "endpoint_count": 0}

        methods: Dict[str, int] = {}
        sources: Dict[str, int] = {}
        for ep in group.endpoints:
            methods[ep.method] = methods.get(ep.method, 0) + 1
            sources[ep.discovered_from] = sources.get(ep.discovered_from, 0) + 1

        return {
            "base_url": base_url,
            "endpoint_count": len(group.endpoints),
            "api_spec_type": group.api_spec_type,
            "methods": methods,
            "discovery_sources": sources,
        }
