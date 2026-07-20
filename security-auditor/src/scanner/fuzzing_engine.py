"""Fuzzing engine for automated vulnerability discovery.

Provides intelligent fuzzing capabilities including:
- URL parameter fuzzing
- Form field fuzzing
- JSON body fuzzing
- Header fuzzing
- Cookie fuzzing
- Mutation strategies (bit flip, boundary, format string, unicode)
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple
import random
import time
import string

from ..utils.logger import Logger
from .payload_generator import PayloadGenerator

logger = Logger.get_logger("scanner")


@dataclass
class FuzzResult:
    """Result from a single fuzzing iteration."""

    payload: str
    target_parameter: str
    vulnerability_type: str
    triggered_behavior: str
    response_status: int
    response_preview: str = ""
    confidence: float = 0.0
    severity: str = "medium"
    is_vulnerable: bool = False


class FuzzingEngine:
    """Intelligent fuzzing engine for vulnerability discovery.

    Supports multiple fuzz sources and mutation strategies.
    Generates payloads targeting different injection points.

    Usage:
        fuzzer = FuzzingEngine()
        results = fuzzer.fuzz_endpoint("http://localhost:3000/login", method="POST")
    """

    def __init__(self) -> None:
        self._payload_gen = PayloadGenerator()
        self._session = None
        self._fuzzed_params: Set[str] = set()

    def fuzz_endpoint(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[str] = None,
        params: Optional[Dict[str, str]] = None,
        max_iterations: int = 1000,
    ) -> List[FuzzResult]:
        """Fuzz an endpoint with various payloads and strategies.

        Args:
            url: Target endpoint URL.
            method: HTTP method.
            headers: Optional request headers.
            body: Optional request body.
            params: Optional query parameters.
            max_iterations: Maximum fuzzing iterations.

        Returns:
            List of fuzz results flagged as potentially vulnerable.
        """
        import requests as req_lib
        self._session = req_lib.Session()
        results: List[FuzzResult] = []
        iterations = 0

        strategies = [
            ("url_parameters", self._fuzz_url_params),
            ("form_fields", self._fuzz_form_fields),
            ("json_body", self._fuzz_json_body),
            ("headers", self._fuzz_headers),
            ("cookies", self._fuzz_cookies),
        ]

        for strategy_name, strategy_fn in strategies:
            if iterations >= max_iterations:
                break

            strategy_results = strategy_fn(
                url, method, headers, body, params,
                max_iterations - iterations,
            )
            results.extend(strategy_results)
            iterations += len(strategy_results)

        logger.info(
            f"Fuzzing complete: {len(results)} potential vulnerabilities found "
            f"from {iterations} iterations on {url}",
            extra={"component": "fuzzer"},
        )
        return results

    def _fuzz_url_params(
        self,
        url: str,
        method: str,
        headers: Optional[Dict[str, str]],
        body: Optional[str],
        params: Optional[Dict[str, str]],
        max_iter: int,
    ) -> List[FuzzResult]:
        """Fuzz URL query parameters.

        Args:
            url: Target URL.
            method: HTTP method.
            headers: Request headers.
            body: Request body.
            params: Current query parameters.
            max_iter: Maximum iterations.

        Returns:
            List of fuzz results.
        """
        results: List[FuzzResult] = []
        test_params = params or {}

        if not test_params:
            # Try common parameters
            common_params = [
                "id", "name", "user", "email", "search", "q", "page",
                "limit", "sort", "filter", "token", "key", "debug",
            ]
            test_params = {p: "test" for p in common_params}

        payloads = self._payload_gen.generate_batch(
            count=min(max_iter, 50),
            types=["injection", "xss", "path_traversal"],
        )

        for param_name in test_params:
            for payload in payloads:
                try:
                    test_params_copy = test_params.copy()
                    test_params_copy[param_name] = payload
                    response = self._session.request(
                        method, url, headers=headers,
                        params=test_params_copy, timeout=5,
                    )
                    result = self._analyze_response(
                        payload=payload,
                        parameter=param_name,
                        response=response,
                    )
                    if result:
                        results.append(result)
                except Exception:
                    continue

        return results

    def _fuzz_form_fields(
        self,
        url: str,
        method: str,
        headers: Optional[Dict[str, str]],
        body: Optional[str],
        params: Optional[Dict[str, str]],
        max_iter: int,
    ) -> List[FuzzResult]:
        """Fuzz form fields in POST/PUT requests.

        Args:
            url: Target URL.
            method: HTTP method.
            headers: Request headers.
            body: Request body.
            params: Current params.
            max_iter: Maximum iterations.

        Returns:
            List of fuzz results.
        """
        results: List[FuzzResult] = []

        if method not in ("POST", "PUT", "PATCH"):
            return results

        payloads = self._payload_gen.generate_batch(
            count=min(max_iter // 2, 30),
            types=["injection", "xss", "command_injection"],
        )

        form_fields = ["username", "password", "email", "name", "comment",
                       "search", "query", "input", "data"]

        for field in form_fields:
            for payload in payloads:
                try:
                    form_data = {field: payload}
                    response = self._session.request(
                        method, url, headers=headers,
                        data=form_data, timeout=5,
                    )
                    result = self._analyze_response(
                        payload=payload,
                        parameter=field,
                        response=response,
                    )
                    if result:
                        results.append(result)
                except Exception:
                    continue

        return results

    def _fuzz_json_body(
        self,
        url: str,
        method: str,
        headers: Optional[Dict[str, str]],
        body: Optional[str],
        params: Optional[Dict[str, str]],
        max_iter: int,
    ) -> List[FuzzResult]:
        """Fuzz JSON request bodies.

        Args:
            url: Target URL.
            method: HTTP method.
            headers: Request headers.
            body: Request body.
            params: Current params.
            max_iter: Maximum iterations.

        Returns:
            List of fuzz results.
        """
        results: List[FuzzResult] = []

        if method not in ("POST", "PUT", "PATCH"):
            return results

        payloads = self._payload_gen.generate_batch(
            count=min(max_iter // 3, 30),
            types=["injection", "json_injection"],
        )

        json_fields = ["data", "query", "input", "value", "filter", "where"]

        for field in json_fields:
            for payload in payloads:
                try:
                    json_data = {field: payload}
                    json_headers = {**(headers or {}), "Content-Type": "application/json"}
                    response = self._session.request(
                        method, url, headers=json_headers,
                        json=json_data, timeout=5,
                    )
                    result = self._analyze_response(
                        payload=payload,
                        parameter=field,
                        response=response,
                    )
                    if result:
                        results.append(result)
                except Exception:
                    continue

        return results

    def _fuzz_headers(
        self,
        url: str,
        method: str,
        headers: Optional[Dict[str, str]],
        body: Optional[str],
        params: Optional[Dict[str, str]],
        max_iter: int,
    ) -> List[FuzzResult]:
        """Fuzz HTTP headers.

        Args:
            url: Target URL.
            method: HTTP method.
            headers: Request headers.
            body: Request body.
            params: Current params.
            max_iter: Maximum iterations.

        Returns:
            List of fuzz results.
        """
        results: List[FuzzResult] = []
        base_headers = headers or {}

        fuzz_headers = {
            "X-Forwarded-For": ["127.0.0.1", "localhost", "0.0.0.0"],
            "X-Forwarded-Host": ["localhost", "internal.service"],
            "Host": ["localhost:8080", "admin"],
            "Origin": ["https://evil.com", "null"],
            "Referer": ["https://evil.com/"],
        }

        for header_name, payloads in fuzz_headers.items():
            for payload in payloads:
                try:
                    test_headers = base_headers.copy()
                    test_headers[header_name] = payload
                    response = self._session.request(
                        method, url, headers=test_headers,
                        timeout=5,
                    )
                    if response.status_code in (200, 301, 302) and response.status_code != 403:
                        result = FuzzResult(
                            payload=payload,
                            target_parameter=header_name,
                            vulnerability_type="header_injection",
                            triggered_behavior=f"Status {response.status_code} with header manipulation",
                            response_status=response.status_code,
                            confidence=0.3,
                            severity="medium",
                            is_vulnerable=True,
                        )
                        results.append(result)
                except Exception:
                    continue

        return results

    def _fuzz_cookies(
        self,
        url: str,
        method: str,
        headers: Optional[Dict[str, str]],
        body: Optional[str],
        params: Optional[Dict[str, str]],
        max_iter: int,
    ) -> List[FuzzResult]:
        """Fuzz cookie values.

        Args:
            url: Target URL.
            method: HTTP method.
            headers: Request headers.
            body: Request body.
            params: Current params.
            max_iter: Maximum iterations.

        Returns:
            List of fuzz results.
        """
        results: List[FuzzResult] = []
        base_headers = headers or {}
        payloads = self._payload_gen.generate_batch(count=10, types=["xss"])

        common_cookies = ["session", "token", "auth", "user", "lang", "theme"]

        for cookie_name in common_cookies:
            for payload in payloads:
                try:
                    test_headers = base_headers.copy()
                    test_headers["Cookie"] = f"{cookie_name}={payload}"
                    response = self._session.request(
                        method, url, headers=test_headers, timeout=5,
                    )
                    if response.status_code == 200:
                        response_text = (response.text or "").lower()
                        # Check if payload reflected in response
                        if payload.lower() in response_text:
                            result = FuzzResult(
                                payload=payload,
                                target_parameter=cookie_name,
                                vulnerability_type="cookie_injection",
                                triggered_behavior="Payload reflected in response",
                                response_status=response.status_code,
                                response_preview=response.text[:200],
                                confidence=0.5,
                                severity="medium",
                                is_vulnerable=True,
                            )
                            results.append(result)
                except Exception:
                    continue

        return results

    def _analyze_response(
        self,
        payload: str,
        parameter: str,
        response: Any,
    ) -> Optional[FuzzResult]:
        """Analyze an HTTP response for vulnerability indicators.

        Args:
            payload: The fuzz payload sent.
            parameter: The parameter that was fuzzed.
            response: HTTP response object.

        Returns:
            FuzzResult if vulnerable, None otherwise.
        """
        if response is None:
            return None

        response_text = (response.text or "").lower()
        status = response.status_code

        # Check for error-based injection indicators
        error_patterns = {
            "sql_error": [
                "sql syntax", "mysql_fetch", "ora-", "postgresql",
                "driver error", "sqlite", "unclosed quotation mark",
            ],
            "command_execution": [
                "root:", "uid=", "drw", "total", "directory of",
                "volume in drive",
            ],
            "path_disclosure": [
                "traceback", "stack trace", "in <module>", "file \"",
                "warning: ", "fatal error",
            ],
        }

        for vuln_type, patterns in error_patterns.items():
            if any(p in response_text for p in patterns):
                return FuzzResult(
                    payload=payload,
                    target_parameter=parameter,
                    vulnerability_type=vuln_type,
                    triggered_behavior=f"Error pattern '{vuln_type}' detected in response",
                    response_status=status,
                    response_preview=response.text[:300],
                    confidence=0.6,
                    severity="high" if vuln_type == "sql_error" else "medium",
                    is_vulnerable=True,
                )

        # Check for reflected XSS
        if payload.lower() in response_text and len(payload) > 3:
            # Check if script context exists
            script_contexts = ["<script", "onerror=", "javascript:"]
            if any(ctx in response_text for ctx in script_contexts):
                return FuzzResult(
                    payload=payload,
                    target_parameter=parameter,
                    vulnerability_type="reflected_xss",
                    triggered_behavior="Payload reflected in script context",
                    response_status=status,
                    response_preview=response.text[:300],
                    confidence=0.4,
                    severity="high",
                    is_vulnerable=True,
                )

        # Check for status-based anomalies
        if status >= 500:
            return FuzzResult(
                payload=payload,
                target_parameter=parameter,
                vulnerability_type="server_error",
                triggered_behavior=f"Server error {status} triggered",
                response_status=status,
                confidence=0.3,
                severity="medium",
                is_vulnerable=True,
            )

        return None

    @staticmethod
    def _mutate_payload(payload: str, strategy: str) -> str:
        """Apply a mutation strategy to a payload.

        Args:
            payload: Original payload string.
            strategy: Mutation strategy name.

        Returns:
            Mutated payload string.
        """
        if strategy == "bit_flip":
            if len(payload) > 0:
                pos = random.randint(0, len(payload) - 1)
                char = chr(ord(payload[pos]) ^ random.randint(1, 255))
                return payload[:pos] + char + payload[pos + 1:]

        elif strategy == "boundary":
            boundaries = [
                "", " ", "\t", "\n", "\r\n", "\x00",
                "0", "99999999999", "-1", "3.14e+999",
                "true", "false", "null", "undefined",
            ]
            return random.choice(boundaries)

        elif strategy == "format_string":
            format_specs = ["%s", "%d", "%x", "%n", "%*.*s", "%08d"]
            return payload + random.choice(format_specs)

        elif strategy == "unicode":
            unicode_chars = [
                "\u2000", "\u2001", "\u2002", "\uff00",
                "\u202e", "\u202d", "\ufeff",
            ]
            return payload + random.choice(unicode_chars)

        return payload + "!"
