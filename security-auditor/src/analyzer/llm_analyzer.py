"""LLM-based vulnerability analysis and report generation.

Uses local LLM models to analyze discovered vulnerabilities, assess
their severity, suggest CVSS scores, and generate human-readable
remediation guidance — all without external API calls.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from ..utils.logger import Logger
from ..models.llm_loader import LLMLoader, InferenceResult
from ..scanner.vulnerability_scanner import Finding

logger = Logger.get_logger("analyzer")


@dataclass
class AnalysisReport:
    """Detailed analysis of a single vulnerability finding."""

    finding_id: str
    title: str
    vulnerability_type: str
    root_cause: str
    impact_analysis: str
    cvss_score: float
    cvss_vector: str
    confidence: float
    remediation_steps: List[str]
    affected_components: List[str]
    references: List[str]
    llm_model_used: str


class LLMAnalyzer:
    """Analyzes vulnerability findings using local LLM inference.

    Features:
    - Classifies vulnerability type and root cause
    - Generates CVSS v3.1 vectors and scores
    - Analyzes business impact and exploitability
    - Produces remediation guidance
    - Filters and prioritizes findings

    Usage:
        analyzer = LLMAnalyzer(llm_loader)
        report = analyzer.analyze_finding(finding)
    """

    def __init__(
        self,
        llm_loader: Optional[LLMLoader] = None,
    ) -> None:
        self._llm = llm_loader
        self._analysis_cache: Dict[str, AnalysisReport] = {}

    @property
    def is_available(self) -> bool:
        """Check if LLM is available for analysis."""
        return self._llm is not None and self._llm.is_loaded

    def analyze_finding(
        self,
        finding: Finding,
        context: Optional[Dict[str, Any]] = None,
    ) -> AnalysisReport:
        """Analyze a vulnerability finding using the LLM.

        Args:
            finding: The vulnerability finding to analyze.
            context: Optional additional context (target info, related findings).

        Returns:
            AnalysisReport with detailed analysis.
        """
        # Check cache first
        cache_key = finding.id
        if cache_key in self._analysis_cache:
            return self._analysis_cache[cache_key]

        if self.is_available:
            report = self._analyze_with_llm(finding, context)
        else:
            report = self._generate_default_analysis(finding)

        self._analysis_cache[cache_key] = report
        return report

    def analyze_batch(
        self,
        findings: List[Finding],
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AnalysisReport]:
        """Analyze multiple findings.

        Args:
            findings: List of findings to analyze.
            context: Optional additional context.

        Returns:
            List of AnalysisReport objects.
        """
        return [self.analyze_finding(f, context) for f in findings]

    def generate_summary(
        self,
        reports: List[AnalysisReport],
    ) -> Dict[str, Any]:
        """Generate a summary analysis from multiple reports.

        Args:
            reports: List of analysis reports.

        Returns:
            Summary dictionary with aggregate insights.
        """
        if not reports:
            return {"vulnerability_count": 0, "top_risks": [], "recommendations": []}

        # Sort by CVSS score descending
        sorted_reports = sorted(reports, key=lambda r: r.cvss_score, reverse=True)

        # Group by vulnerability type
        types: Dict[str, int] = {}
        for r in reports:
            types[r.vulnerability_type] = types.get(r.vulnerability_type, 0) + 1

        # Collect top recommendations
        all_remediation = set()
        for r in reports:
            for step in r.remediation_steps:
                all_remediation.add(step)

        return {
            "vulnerability_count": len(reports),
            "critical_count": sum(1 for r in reports if r.cvss_score >= 9.0),
            "high_count": sum(1 for r in reports if 7.0 <= r.cvss_score < 9.0),
            "medium_count": sum(1 for r in reports if 4.0 <= r.cvss_score < 7.0),
            "low_count": sum(1 for r in reports if r.cvss_score < 4.0),
            "average_cvss": sum(r.cvss_score for r in reports) / len(reports) if reports else 0,
            "top_risks": [{"title": r.title, "cvss": r.cvss_score, "type": r.vulnerability_type}
                         for r in sorted_reports[:5]],
            "vulnerability_types": types,
            "top_recommendations": list(all_remediation)[:10],
            "model_used": reports[0].llm_model_used if reports else "none",
        }

    def _analyze_with_llm(
        self,
        finding: Finding,
        context: Optional[Dict[str, Any]],
    ) -> AnalysisReport:
        """Analyze a finding using the local LLM.

        Args:
            finding: Finding to analyze.
            context: Optional context.

        Returns:
            AnalysisReport from LLM or fallback to default.
        """
        if not self._llm:
            return self._generate_default_analysis(finding)

        prompt = f"""Analyze this security vulnerability and provide a structured report.

Vulnerability Details:
- Title: {finding.title}
- Description: {finding.description}
- Severity (original): {finding.severity}
- Affected Endpoint: {finding.affected_endpoint}
- Affected Parameter: {finding.affected_parameter or 'N/A'}
- Detection Method: {finding.detection_method}
- Current Confidence: {finding.confidence}
- OWASP Category: {finding.owasp_category or 'Uncategorized'}
- CWE ID: {finding.cwe_id or 'Unknown'}
- Remediation (original): {finding.remediation or 'Not provided'}

Please provide in this EXACT format:
1. VULNERABILITY_TYPE: (CWE category name)
2. ROOT_CAUSE: (2-3 sentences explaining root cause)
3. IMPACT_ANALYSIS: (2-3 sentences on potential impact)
4. CVSS_VECTOR: (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N format)
5. CVSS_SCORE: (0.0-10.0)
6. CONFIDENCE: (0.0-1.0)
7. REMEDIATION_STEPS: (numbered list)
8. AFFECTED_COMPONENTS: (comma separated)
"""

        try:
            result = self._llm.infer(prompt, temperature=0.1, max_tokens=1024)
            if result:
                return self._parse_llm_response(result, finding)
        except Exception as e:
            logger.warning(f"LLM analysis failed: {e}", extra={"component": "analyzer"})

        return self._generate_default_analysis(finding)

    def _parse_llm_response(
        self,
        result: InferenceResult,
        finding: Finding,
    ) -> AnalysisReport:
        """Parse the LLM response into a structured AnalysisReport.

        Args:
            result: LLM inference result.
            finding: Original finding.

        Returns:
            Parsed AnalysisReport.
        """
        text = result.text

        def extract(label: str, default: str = "") -> str:
            """Extract a labeled value from the LLM response."""
            import re
            pattern = fr"{label}:\s*(.+?)(?:\n\d\.|\Z)"
            match = re.search(pattern, text, re.DOTALL | re.IGNORECASE)
            if match:
                return match.group(1).strip()
            return default

        def extract_list(label: str) -> List[str]:
            """Extract a numbered list from the LLM response."""
            import re
            pattern = fr"{label}:\s*\n((?:\d+\..+\n?)+)"
            match = re.search(pattern, text, re.DOTALL | re.IGNORECASE)
            if match:
                items = re.findall(r"\d+\.\s*(.+)", match.group(1))
                return [item.strip() for item in items if item.strip()]
            return []

        # Parse CVSS score
        cvss_score = 5.0
        cvss_text = extract("CVSS_SCORE")
        try:
            parsed = float(cvss_text)
            if 0.0 <= parsed <= 10.0:
                cvss_score = parsed
        except (ValueError, TypeError):
            pass

        # Parse confidence
        confidence = finding.confidence
        conf_text = extract("CONFIDENCE")
        try:
            parsed = float(conf_text)
            if 0.0 <= parsed <= 1.0:
                confidence = parsed
        except (ValueError, TypeError):
            pass

        return AnalysisReport(
            finding_id=finding.id,
            title=finding.title,
            vulnerability_type=extract("VULNERABILITY_TYPE", "Unknown"),
            root_cause=extract("ROOT_CAUSE", "Unable to determine root cause."),
            impact_analysis=extract("IMPACT_ANALYSIS", "Unable to determine impact."),
            cvss_score=cvss_score,
            cvss_vector=extract("CVSS_VECTOR", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
            confidence=confidence,
            remediation_steps=extract_list("REMEDIATION_STEPS"),
            affected_components=extract("AFFECTED_COMPONENTS", finding.affected_endpoint).split(","),
            references=[],
            llm_model_used=result.model_used,
        )

    def _generate_default_analysis(self, finding: Finding) -> AnalysisReport:
        """Generate a default analysis without LLM.

        Args:
            finding: Finding to generate analysis for.

        Returns:
            Basic AnalysisReport with heuristic values.
        """
        severity_scores = {
            "critical": 9.5,
            "high": 7.5,
            "medium": 5.0,
            "low": 2.5,
            "info": 0.5,
        }
        cvss = severity_scores.get(finding.severity, 5.0)

        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
        if cvss >= 9.0:
            vector += "C:H/I:H/A:H"
        elif cvss >= 7.0:
            vector += "C:H/I:H/A:N"
        elif cvss >= 4.0:
            vector += "C:L/I:L/A:N"
        else:
            vector += "C:L/I:N/A:N"

        return AnalysisReport(
            finding_id=finding.id,
            title=finding.title,
            vulnerability_type=finding.owasp_category or "Unknown",
            root_cause=finding.description[:200],
            impact_analysis=f"Potential {finding.severity}-severity security issue "
                           f"affecting {finding.affected_endpoint}.",
            cvss_score=cvss,
            cvss_vector=vector,
            confidence=finding.confidence,
            remediation_steps=[
                finding.remediation or "Review and apply secure coding practices.",
                f"Validate input at {finding.affected_endpoint}.",
                "Implement proper access controls.",
            ],
            affected_components=[finding.affected_endpoint],
            references=[],
            llm_model_used="heuristic",
        )

    def clear_cache(self) -> None:
        """Clear the analysis cache."""
        self._analysis_cache.clear()
