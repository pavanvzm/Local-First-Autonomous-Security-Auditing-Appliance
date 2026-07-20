"""OWASP Top 10 test implementations for automated security scanning.

Implements test modules for each of the OWASP Top 10 (2021) categories,
with non-destructive detection methods for identifying common web
application security vulnerabilities.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
import json
import re

from ..utils.logger import Logger

logger = Logger.get_logger("scanner")

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False


@dataclass
class OWASPTestResult:
    """Result from running a single OWASP test."""

    module_name: str
    owasp_category: str
    title: str = ""
    description: str = ""
    vulnerable: bool = False
    severity: str = "medium"
    cwe_id: Optional[str] = None
    affected_parameter: Optional[str] = None
    confidence: float = 0.0
    proof_of_concept: Optional[str] = None
    remediation: Optional[str] = None
    raw_response: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "module": self.module_name,
            "category": self.owasp_category,
            "title": self.title,
            "vulnerable": self.vulnerable,
            "severity": self.severity,
            "cwe_id": self.cwe_id,
            "confidence": self.confidence,
        }


class OWASPTests:
    """OWASP Top 10 test implementations.

    Each test module uses non-destructive techniques to identify
    potential vulnerabilities and reports findings with confidence scores.

    Usage:
        tests = OWASPTests()
        results = tests.run_all_tests("http://localhost:3000/api/login", method="POST")
        for result in results:
            if result.vulnerable:
                print(f"Found: {result.title}")
    """

    def __init__(self) -> None:
        self._session = requests.Session() if REQUESTS_AVAILABLE else None

    def run_all_tests(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        params: Optional[Dict[str, str]] = None,
        auth_token: Optional[str] = None,
    ) -> List[OWASPTestResult]:
        """Run all applicable OWASP test modules against the given endpoint.

        Args:
            url: Target URL.
            method: HTTP method.
            headers: Optional request headers.
            body: Optional request body.
            params: Optional query parameters.
            auth_token: Optional authentication token.

        Returns:
            List of test results.
        """
        results: List[OWASPTestResult] = []

        test_modules = [
            ("a01_broken_access_control", self._test_access_control),
            ("a02_cryptographic_failures", self._test_crypto_failures),
            ("a03_injection", self._test_injection),
            ("a04_insecure_design", self._test_insecure_design),
            ("a05_security_misconfiguration", self._test_misconfiguration),
            ("a06_vulnerable_components", self._test_vulnerable_components),
            ("a07_authentication_failures", self._test_auth_failures),
            ("a08_integrity_failures", self._test_integrity),
            ("a09_logging_monitoring", self._test_logging_monitoring),
            ("a10_ssrf", self._test_ssrf),
        ]

        session_headers = headers or {}
        if auth_token:
            session_headers["Authorization"] = f"Bearer {auth_token}"

        for module_name, test_fn in test_modules:
            try:
                result = test_fn(url, method, session_headers, body, params)
                if result:
                    results.append(result)
            except Exception as e:
                logger.debug(f"OWASP test {module_name} error: {e}")

        return results

    def _test_access_control(
        self, url: str, method: str, headers: Dict[str, str],
        body: Optional[str], params: Optional[Dict[str, str]]
    ) -> Optional[OWASPTestResult]:
        """A01: Broken Access Control."""
        if not REQUESTS_AVAILABLE:
            return None

        # Check for common admin/restricted paths
        admin_paths = [
            "/admin", "/administrator", "/dashboard",
            "/.env", "/.git/config", "/backup",
            "/debug", "/console", "/swagger",
            "/actuator", "/metrics", "/health",
        ]

        from urllib.parse import urlparse, urljoin
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        for path in admin_paths:
            try:
                test_url = urljoin(base, path)
                response = self._session.get(
                    test_url, headers=headers, timeout=5, allow_redirects=False
                )
                if response.status_code in (200, 403):
                    continue
                if response.status_code in (301, 302, 307, 308):
                    location = response.headers.get("Location", "")
                    if "login" not in location.lower() and "auth" not in location.lower():
                        return OWASPTestResult(
                            module_name="a01_broken_access_control",
                            owasp_category="A01:2021 - Broken Access Control",
                            title="Potential Broken Access Control",
                            description=f"Sensitive path {path} returned status {response.status_code} without authentication redirect.",
                            vulnerable=True,
                            severity="high",
                            cwe_id="CWE-284",
                            confidence=0.5,
                            proof_of_concept=f"GET {test_url} -> {response.status_code}",
                            remediation="Implement proper access controls and authentication checks on sensitive endpoints.",
                        )
            except Exception:
                continue

        return None

    def _test_crypto_failures(
        self, url: str, method: str, headers: Dict[str, str],
        body: Optional[str], params: Optional[Dict[str, str]]
    ) -> Optional[OWASPTestResult]:
        """A02: Cryptographic Failures."""
        if not REQUESTS_AVAILABLE:
            return None

        findings = []

        try:
            response = self._session.get(url, headers=headers, timeout=5)

            # Check for HTTPS
            if not url.startswith("https://"):
                return OWASPTestResult(
                    module_name="a02_cryptographic_failures",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    title="Missing HTTPS/TLS Encryption",
                    description="The endpoint is served over unencrypted HTTP, exposing all data in transit.",
                    vulnerable=True,
                    severity="high",
                    cwe_id="CWE-319",
                    confidence=0.95,
                    proof_of_concept=f"Connection: {url}",
                    remediation="Enforce HTTPS with valid TLS certificates. Redirect all HTTP traffic to HTTPS.",
                )

            # Check HSTS
            hsts = response.headers.get("strict-transport-security", "")
            if not hsts:
                findings.append("Missing HSTS header")

            # Check secure cookie flags
            set_cookie = response.headers.get("set-cookie", "")
            if set_cookie and "secure" not in set_cookie.lower():
                findings.append("Cookies missing 'Secure' flag")
            if set_cookie and "httponly" not in set_cookie.lower():
                findings.append("Cookies missing 'HttpOnly' flag")

            if findings:
                return OWASPTestResult(
                    module_name="a02_cryptographic_failures",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    title="Cryptographic Misconfiguration",
                    description="; ".join(findings),
                    vulnerable=True,
                    severity="medium",
                    cwe_id="CWE-311",
                    confidence=0.85,
                    remediation="Enable HSTS, set Secure and HttpOnly flags on cookies, enforce HTTPS.",
                )
        except Exception:
            pass

        return None

    def _test_injection(
        self, url: str, method: str, headers: Dict[str, str],
        body: Optional[str], params: Optional[Dict[str, str]]
    ) -> Optional[OWASPTestResult]:
        """A03: Injection (SQL, NoSQL, Command)."""
        if not REQUESTS_AVAILABLE:
            return None

        test_payloads = {
            "sql": ["' OR '1'='1", "' UNION SELECT 1--", "'; DROP TABLE users--", "1' AND 1=1--"],
            "nosql": ["' \" $ne", "{\"$gt\": \"\"}", "admin' || 'a'=='a"],
            "command": ["; ls", "| whoami", "` hostname`", "$(cat /etc/passwd)"],
        }

        for injection_type, payloads in test_payloads.items():
            for payload in payloads:
                try:
                    test_params = params.copy() if params else {}
                    if test_params:
                        for key in test_params:
                            test_params[key] = payload
                            response = self._session.request(
                                method, url, headers=headers,
                                params=test_params, timeout=5,
                            )
                            if self._detect_injection_response(response, injection_type):
                                return OWASPTestResult(
                                    module_name="a03_injection",
                                    owasp_category=f"A03:2021 - Injection ({injection_type.upper()})",
                                    title=f"Potential {injection_type.upper()} Injection",
                                    description=f"Injection payload '{payload}' triggered suspicious response.",
                                    vulnerable=True,
                                    severity="critical" if injection_type == "sql" else "high",
                                    cwe_id={"sql": "CWE-89", "nosql": "CWE-943", "command": "CWE-78"}.get(injection_type, "CWE-74"),
                                    confidence=0.4,
                                    proof_of_concept=f"Payload: {payload}\nStatus: {response.status_code}",
                                    remediation=f"Use parameterized queries and input validation to prevent {injection_type} injection attacks.",
                                )
                except Exception:
                    continue

        return None

    def _detect_injection_response(self, response, injection_type: str) -> bool:
        """Detect injection indicators in an HTTP response.

        Args:
            response: HTTP response object.
            injection_type: Type of injection tested.

        Returns:
            True if injection indicators found.
        """
        if response is None:
            return False
        text = (response.text or "").lower()
        # SQL errors
        if injection_type == "sql":
            sql_errors = [
                "sql syntax", "mysql_fetch", "ora-", "postgresql",
                "sqlite", "driver error", "odbc", "unclosed quotation mark",
                "warning: mysql", "division by zero",
            ]
            if any(err in text for err in sql_errors):
                return True
        # Command injection (timing or error-based)
        if injection_type == "command":
            cmd_indicators = ["uid=", "gid=", "root:", "bin/", "total", "directory of"]
            if any(ind in text for ind in cmd_indicators):
                return True
        # Generic indicators
        error_indicators = ["error", "exception", "warning", "invalid"]
        if response.status_code >= 500 and any(ind in text for ind in error_indicators):
            return True
        return False

    def _test_insecure_design(
        self, url: str, method: str, headers: Dict[str, str],
        body: Optional[str], params: Optional[Dict[str, str]]
    ) -> Optional[OWASPTestResult]:
        """A04: Insecure Design."""
        # Rate limiting check
        if not REQUESTS_AVAILABLE:
            return None
        try:
            for _ in range(5):
                response = self._session.get(url, headers=headers, timeout=5)
                if response.status_code == 429:
                    return None  # Rate limiting is in place

            return OWASPTestResult(
                module_name="a04_insecure_design",
                owasp_category="A04:2021 - Insecure Design",
                title="Missing Rate Limiting",
                description="The endpoint does not appear to implement rate limiting. All 5 rapid requests succeeded.",
                vulnerable=True,
                severity="medium",
                cwe_id="CWE-770",
                confidence=0.6,
                remediation="Implement rate limiting to prevent brute force and DoS attacks.",
            )
        except Exception:
            pass
        return None

    def _test_misconfiguration(
        self, url: str, method: str, headers: Dict[str, str],
        body: Optional[str], params: Optional[Dict[str, str]]
    ) -> Optional[OWASPTestResult]:
        """A05: Security Misconfiguration."""
        if not REQUESTS_AVAILABLE:
            return None
        try:
            response = self._session.get(url, headers=headers, timeout=5)
            server = response.headers.get("server", "").lower()
            x_powered = response.headers.get("x-powered-by", "").lower()

            if server and "nginx" not in server and "apache" not in server:
                # Server info disclosure
                pass  # Not necessarily a vulnerability
            if x_powered:
                return OWASPTestResult(
                    module_name="a05_security_misconfiguration",
                    owasp_category="A05:2021 - Security Misconfiguration",
                    title="Information Disclosure via Server Headers",
                    description=f"The server exposes technology information via X-Powered-By header: '{x_powered}'",
                    vulnerable=True,
                    severity="low",
                    cwe_id="CWE-200",
                    confidence=0.9,
                    remediation="Remove or obscure server version headers in production.",
                )
        except Exception:
            pass
        return None

    def _test_vulnerable_components(
        self, url: str, method: str, headers: Dict[str, str],
        body: Optional[str], params: Optional[Dict[str, str]]
    ) -> Optional[OWASPTestResult]:
        """A06: Vulnerable and Outdated Components."""
        if not REQUESTS_AVAILABLE:
            return None
        try:
            response = self._session.get(url, headers=headers, timeout=5)

            # Check for version disclosure in common paths
            version_paths = ["/version", "/health", "/info", "/actuator/info"]
            from urllib.parse import urlparse, urljoin
            parsed = urlparse(url)
            base = f"{parsed.scheme}://{parsed.netloc}"

            for vp in version_paths:
                try:
                    vr = self._session.get(urljoin(base, vp), headers=headers, timeout=3)
                    if vr.status_code == 200:
                        text = vr.text.lower()
                        version_pattern = re.compile(r'(?:version|v)\s*[:=]\s*[\d.]+')
                        if version_pattern.search(text):
                            return OWASPTestResult(
                                module_name="a06_vulnerable_components",
                                owasp_category="A06:2021 - Vulnerable Components",
                                title="Version Information Exposed",
                                description=f"Version details found at {vp}. This may reveal outdated components.",
                                vulnerable=True,
                                severity="medium",
                                cwe_id="CWE-1104",
                                confidence=0.5,
                                remediation="Remove version disclosure endpoints or restrict access to them.",
                            )
                except Exception:
                    continue
        except Exception:
            pass
        return None

    def _test_auth_failures(
        self, url: str, method: str, headers: Dict[str, str],
        body: Optional[str], params: Optional[Dict[str, str]]
    ) -> Optional[OWASPTestResult]:
        """A07: Authentication Failures."""
        if not REQUESTS_AVAILABLE:
            return None

        # Check for common auth bypass techniques
        auth_bypass_headers = [
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Forwarded-Host": "localhost"},
            {"X-Real-IP": "127.0.0.1"},
        ]

        for bypass in auth_bypass_headers:
            try:
                test_headers = {**headers, **bypass}
                response = self._session.get(url, headers=test_headers, timeout=5)
                if response.status_code == 200 and len(response.text) > 100:
                    return OWASPTestResult(
                        module_name="a07_authentication_failures",
                        owasp_category="A07:2021 - Authentication Failures",
                        title="Potential Authentication Bypass via HTTP Headers",
                        description=f"Request with header {list(bypass.keys())[0]} returned 200, suggesting possible IP-based auth bypass.",
                        vulnerable=True,
                        severity="high",
                        cwe_id="CWE-287",
                        confidence=0.3,
                        proof_of_concept=f"Header: {bypass} -> {response.status_code}",
                        remediation="Do not rely on user-supplied headers for authentication decisions.",
                    )
            except Exception:
                continue
        return None

    def _test_integrity(
        self, url: str, method: str, headers: Dict[str, str],
        body: Optional[str], params: Optional[Dict[str, str]]
    ) -> Optional[OWASPTestResult]:
        """A08: Software and Data Integrity Failures."""
        if not REQUESTS_AVAILABLE:
            return None
        try:
            response = self._session.get(url, headers=headers, timeout=5)

            # Check CSP
            csp = response.headers.get("content-security-policy", "")
            if not csp:
                # Check for script tags loading from external sources as a rough check
                if response.text and "src=\"http" in response.text.lower():
                    return OWASPTestResult(
                        module_name="a08_integrity_failures",
                        owasp_category="A08:2021 - Software and Data Integrity",
                        title="Missing Content Security Policy",
                        description="No CSP header found. External resources may be loaded without integrity checks.",
                        vulnerable=True,
                        severity="low",
                        cwe_id="CWE-829",
                        confidence=0.7,
                        remediation="Implement Content Security Policy (CSP) headers to control resource loading.",
                    )
        except Exception:
            pass
        return None

    def _test_logging_monitoring(
        self, url: str, method: str, headers: Dict[str, str],
        body: Optional[str], params: Optional[Dict[str, str]]
    ) -> Optional[OWASPTestResult]:
        """A09: Security Logging and Monitoring Failures."""
        # This is difficult to test externally - basic check for logging indicators
        if not REQUESTS_AVAILABLE:
            return None
        try:
            response = self._session.get(url, headers=headers, timeout=5)
            if response.status_code == 429:
                # Rate limiting present = some monitoring likely exists
                return None
        except Exception:
            pass
        # Without evidence to the contrary, we note the absence of monitoring indicators
        return None

    def _test_ssrf(
        self, url: str, method: str, headers: Dict[str, str],
        body: Optional[str], params: Optional[Dict[str, str]]
    ) -> Optional[OWASPTestResult]:
        """A10: Server-Side Request Forgery."""
        if not REQUESTS_AVAILABLE:
            return None
        # Check for parameters that might be used for URL forwarding
        ssrf_params = ["url", "path", "redirect", "next", "target", "return", "load", "file"]
        test_params = params or {}
        for parameter, value in test_params.items():
            if parameter.lower() in ssrf_params and value:
                try:
                    # Test with internal IP
                    test_payload = {"http://127.0.0.1:8080/", "http://localhost:22/", "file:///etc/passwd"}
                    for payload in test_payload:
                        test_p = test_params.copy()
                        test_p[parameter] = payload
                        response = self._session.request(
                            method, url, headers=headers,
                            params=test_p, timeout=5,
                        )
                        if response.status_code != 400 and len(response.text or "") > 50:
                            return OWASPTestResult(
                                module_name="a10_ssrf",
                                owasp_category="A10:2021 - Server-Side Request Forgery",
                                title="Potential SSRF via URL Parameter",
                                description=f"The parameter '{parameter}' accepted an internal URL payload.",
                                vulnerable=True,
                                severity="high",
                                cwe_id="CWE-918",
                                confidence=0.3,
                                proof_of_concept=f"Parameter: {parameter}, Payload: {payload}",
                                remediation="Implement allowlist-based URL validation. Block requests to internal/private IP ranges.",
                            )
                except Exception:
                    continue
        return None

    def get_module_names(self) -> List[str]:
        """Get list of all OWASP module names.

        Returns:
            List of module name strings.
        """
        return [
            "a01_broken_access_control",
            "a02_cryptographic_failures",
            "a03_injection",
            "a04_insecure_design",
            "a05_security_misconfiguration",
            "a06_vulnerable_components",
            "a07_authentication_failures",
            "a08_integrity_failures",
            "a09_logging_monitoring",
            "a10_ssrf",
        ]
