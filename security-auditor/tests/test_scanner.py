"""Tests for the scanner module."""

import pytest
from unittest.mock import MagicMock, patch
from src.scanner.vulnerability_scanner import VulnerabilityScanner, ScanConfig, Finding, ScanResult
from src.scanner.owasp_tests import OWASPTests, OWASPTestResult
from src.scanner.fuzzing_engine import FuzzingEngine, FuzzResult
from src.scanner.payload_generator import PayloadGenerator, Payload


class TestVulnerabilityScanner:
    """Test suite for VulnerabilityScanner."""

    def test_init_default_config(self):
        """Test initialization with default config."""
        scanner = VulnerabilityScanner()
        assert scanner._config.non_destructive_only is True
        assert scanner._config.min_confidence_threshold == 0.6

    def test_init_custom_config(self):
        """Test initialization with custom config."""
        config = ScanConfig(non_destructive_only=False, min_confidence_threshold=0.8)
        scanner = VulnerabilityScanner(config)
        assert scanner._config.non_destructive_only is False
        assert scanner._config.min_confidence_threshold == 0.8

    def test_scan_endpoint(self):
        """Test scanning an endpoint."""
        scanner = VulnerabilityScanner()
        with patch('src.scanner.owasp_tests.requests') as mock_requests:
            # Mock response
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.headers = {}
            mock_response.text = "<html></html>"
            mock_requests.Session.return_value.get.return_value = mock_response

            result = scanner.scan_endpoint("http://test.local/api/test", method="GET")
            assert isinstance(result, ScanResult)
            assert result.target == "http://test.local/api/test"

    def test_finding_creation(self):
        """Test Finding creation and serialization."""
        finding = Finding(
            title="SQL Injection Test",
            description="Test vulnerability",
            severity="critical",
            affected_endpoint="/api/login",
            confidence=0.95,
        )
        data = finding.to_dict()
        assert data["title"] == "SQL Injection Test"
        assert data["severity"] == "critical"
        assert data["confidence"] == 0.95

    def test_finding_id_uniqness(self):
        """Test that finding IDs are unique."""
        f1 = Finding(title="Test 1")
        f2 = Finding(title="Test 2")
        assert f1.id != f2.id

    def test_severity_filtering(self):
        """Test filtering findings by severity."""
        scanner = VulnerabilityScanner()
        scanner._findings = {
            "a": Finding(title="Crit", severity="critical"),
            "b": Finding(title="High", severity="high"),
            "c": Finding(title="Low", severity="low"),
        }
        critical = scanner.get_findings_by_severity("critical")
        assert len(critical) == 1

        medium_and_above = scanner.get_findings_by_severity("medium")
        assert len(medium_and_above) >= 2


class TestPayloadGenerator:
    """Test suite for PayloadGenerator."""

    def test_sql_injection_payloads(self):
        """Test SQL injection payload generation."""
        gen = PayloadGenerator()
        payloads = gen.get_sql_injection_payloads()
        assert len(payloads) > 0
        assert all(p.type == "sql" for p in payloads)
        assert any("' OR '1'='1" in p.value for p in payloads)

    def test_xss_payloads(self):
        """Test XSS payload generation."""
        gen = PayloadGenerator()
        payloads = gen.get_xss_payloads()
        assert len(payloads) > 0
        assert all(p.type == "xss" for p in payloads)
        assert any("<script>" in p.value for p in payloads)

    def test_generate_batch(self):
        """Test batch generation."""
        gen = PayloadGenerator()
        batch = gen.generate_batch(count=50, types=["sql", "xss"])
        assert len(batch) <= 50
        assert len(batch) > 0

    def test_get_summary(self):
        """Test payload summary."""
        gen = PayloadGenerator()
        summary = gen.get_summary()
        assert "total" in summary
        assert summary["total"] > 0

    def test_register_custom(self):
        """Test custom payload registration."""
        gen = PayloadGenerator()
        gen.register_custom_payload(Payload("custom-payload", "custom"))
        summary = gen.get_summary()
        assert summary["custom"] == 1


class TestFuzzingEngine:
    """Test suite for FuzzingEngine."""

    def test_init(self):
        """Test initialization."""
        fuzzer = FuzzingEngine()
        assert fuzzer is not None

    def test_fuzz_result_creation(self):
        """Test FuzzResult creation."""
        result = FuzzResult(
            payload="test' OR '1'='1",
            target_parameter="username",
            vulnerability_type="sql_injection",
            triggered_behavior="Error in response",
            response_status=500,
            is_vulnerable=True,
        )
        assert result.is_vulnerable is True
        assert result.vulnerability_type == "sql_injection"


class TestOWASPTests:
    """Test suite for OWASPTests."""

    def test_get_module_names(self):
        """Test module name listing."""
        tests = OWASPTests()
        modules = tests.get_module_names()
        assert len(modules) == 10
        assert "a01_broken_access_control" in modules
        assert "a03_injection" in modules

    def test_owasp_result_creation(self):
        """Test OWASPTestResult creation."""
        result = OWASPTestResult(
            module_name="a03_injection",
            owasp_category="A03:2021 - Injection",
            title="SQL Injection Test",
            vulnerable=True,
            severity="critical",
        )
        assert result.vulnerable is True
        data = result.to_dict()
        assert data["module"] == "a03_injection"
        assert data["severity"] == "critical"
