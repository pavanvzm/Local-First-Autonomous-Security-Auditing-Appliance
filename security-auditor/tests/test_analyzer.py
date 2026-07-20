"""Tests for the analyzer module."""

import pytest
from unittest.mock import MagicMock, patch
from src.analyzer.llm_analyzer import LLMAnalyzer, AnalysisReport
from src.analyzer.risk_assessor import RiskAssessor, RiskScore, RiskLevel
from src.analyzer.false_positive_filter import FalsePositiveFilter, FilterResult
from src.scanner.vulnerability_scanner import Finding


class TestLLMAnalyzer:
    """Test suite for LLMAnalyzer."""

    def test_init_without_llm(self):
        """Test initialization without LLM."""
        analyzer = LLMAnalyzer()
        assert analyzer.is_available is False

    def test_analyze_finding_default(self):
        """Test analysis without LLM uses default."""
        analyzer = LLMAnalyzer()
        finding = Finding(
            title="SQL Injection",
            description="SQL injection in login",
            severity="high",
            affected_endpoint="/api/login",
            confidence=0.8,
        )
        report = analyzer.analyze_finding(finding)
        assert isinstance(report, AnalysisReport)
        assert report.finding_id == finding.id
        assert report.cvss_score > 0
        assert len(report.remediation_steps) > 0

    def test_generate_summary_empty(self):
        """Test summary generation with no reports."""
        analyzer = LLMAnalyzer()
        summary = analyzer.generate_summary([])
        assert summary["vulnerability_count"] == 0

    def test_generate_summary_with_reports(self):
        """Test summary generation with reports."""
        analyzer = LLMAnalyzer()
        reports = [
            AnalysisReport(
                finding_id="vuln-1",
                title="Critical SQLi",
                vulnerability_type="SQL Injection",
                root_cause="Unsanitized input",
                impact_analysis="Data breach",
                cvss_score=9.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                confidence=0.95,
                remediation_steps=["Use parameterized queries"],
                affected_components=["/api/login"],
                references=[],
                llm_model_used="heuristic",
            )
        ]
        summary = analyzer.generate_summary(reports)
        assert summary["vulnerability_count"] == 1
        assert summary["average_cvss"] == 9.5

    def test_clear_cache(self):
        """Test cache clearing."""
        analyzer = LLMAnalyzer()
        finding = Finding(title="Test")
        analyzer.analyze_finding(finding)
        assert len(analyzer._analysis_cache) == 1
        analyzer.clear_cache()
        assert len(analyzer._analysis_cache) == 0


class TestRiskAssessor:
    """Test suite for RiskAssessor."""

    def test_assess_default(self):
        """Test basic risk assessment."""
        assessor = RiskAssessor()
        finding = Finding(
            title="SQL Injection",
            severity="critical",
            affected_endpoint="/api/login",
            confidence=0.9,
        )
        risk = assessor.assess(finding)
        assert isinstance(risk, RiskScore)
        assert risk.base_cvss >= 9.0
        assert risk.priority == 1

    def test_assess_with_context(self):
        """Test risk assessment with environmental context."""
        assessor = RiskAssessor()
        finding = Finding(title="XSS", severity="medium", affected_endpoint="/search")
        risk = assessor.assess(finding, context={"data_sensitivity": "pii", "exposure": "public"})
        assert risk.environmental_cvss > risk.base_cvss  # Context increases score

    def test_priority_summary(self):
        """Test priority summary generation."""
        assessor = RiskAssessor()
        findings = [
            (Finding(title="Crit", severity="critical"), RiskScore(
                base_cvss=9.5, environmental_cvss=9.5, exploitability_score=8.0,
                remediation_effort="hours", business_impact="critical",
                attack_complexity="low", priority=1, recommendation="Fix now"
            )),
            (Finding(title="Low", severity="low"), RiskScore(
                base_cvss=2.5, environmental_cvss=2.5, exploitability_score=1.0,
                remediation_effort="minutes", business_impact="low",
                attack_complexity="high", priority=4, recommendation="Track"
            )),
        ]
        summary = assessor.get_priority_summary(findings)
        assert summary["total"] == 2
        assert summary["critical"] == 1

    def test_clear_cache(self):
        """Test cache clearing."""
        assessor = RiskAssessor()
        finding = Finding(title="Test", severity="medium")
        assessor.assess(finding)
        assert len(assessor._risk_cache) == 1
        assessor.clear_cache()
        assert len(assessor._risk_cache) == 0


class TestFalsePositiveFilter:
    """Test suite for FalsePositiveFilter."""

    def test_init(self):
        """Test initialization."""
        fp_filter = FalsePositiveFilter()
        assert fp_filter._threshold == 0.7
        stats = fp_filter.get_statistics()
        assert stats["total_evaluated"] == 0

    def test_evaluate_low_confidence(self):
        """Test evaluation of low confidence finding."""
        fp_filter = FalsePositiveFilter()
        finding = Finding(
            title="Test Finding",
            description="Potential issue",
            severity="medium",
            confidence=0.2,  # Very low confidence
        )
        result = fp_filter.evaluate(finding)
        assert isinstance(result, FilterResult)
        assert result.filter_source in ("heuristic", "pattern_db", "default")

    def test_evaluate_high_confidence(self):
        """Test evaluation of high confidence finding."""
        fp_filter = FalsePositiveFilter()
        finding = Finding(
            title="Confirmed SQL Injection",
            description="SQL injection vulnerability with PoC",
            severity="critical",
            confidence=0.95,
            proof_of_concept="' OR '1'='1",
        )
        result = fp_filter.evaluate(finding)
        assert isinstance(result, FilterResult)

    def test_add_known_pattern(self):
        """Test adding known false positive patterns."""
        fp_filter = FalsePositiveFilter()
        fp_filter.add_known_pattern("test pattern", "Test pattern description")
        assert len(fp_filter._known_patterns) == 1

    def test_statistics(self):
        """Test statistics tracking."""
        fp_filter = FalsePositiveFilter()
        fp_filter.evaluate(Finding(title="Test", confidence=0.2))
        fp_filter.evaluate(Finding(title="Test2", confidence=0.9))
        stats = fp_filter.get_statistics()
        assert stats["total_evaluated"] == 2
