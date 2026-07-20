"""Risk assessment engine for vulnerability prioritization.

Evaluates and scores vulnerabilities based on:
- CVSS scoring with environmental modifications
- Exploitability analysis
- Business impact context
- Remediation effort estimation
- Attack path analysis from graph database
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from enum import Enum

from ..utils.logger import Logger
from ..scanner.vulnerability_scanner import Finding
from .llm_analyzer import AnalysisReport

logger = Logger.get_logger("analyzer")


class RiskLevel(Enum):
    """Risk level classification."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class RiskScore:
    """Comprehensive risk score for a vulnerability."""

    base_cvss: float
    environmental_cvss: float
    exploitability_score: float
    remediation_effort: str  # minutes, hours, days, weeks
    business_impact: str  # low, medium, high, critical
    attack_complexity: str  # low, medium, high
    priority: int  # 1 (highest) to 5 (lowest)
    recommendation: str

    @property
    def combined_score(self) -> float:
        """Weighted combination of all risk factors."""
        return (
            self.environmental_cvss * 0.4 +
            self.exploitability_score * 0.3 +
            self._impact_to_score(self.business_impact) * 0.3
        )

    @staticmethod
    def _impact_to_score(impact: str) -> float:
        mapping = {"critical": 10.0, "high": 7.5, "medium": 5.0, "low": 2.5}
        return mapping.get(impact, 5.0)


class RiskAssessor:
    """Assesses and prioritizes vulnerability risks.

    Combines CVSS scoring with environmental context, exploitability
    analysis, and remediation effort estimation to produce actionable
    risk scores and prioritization.

    Usage:
        assessor = RiskAssessor()
        risk = assessor.assess(finding, analysis, context={"has_auth": True})
    """

    def __init__(self) -> None:
        self._risk_cache: Dict[str, RiskScore] = {}

    def assess(
        self,
        finding: Finding,
        analysis: Optional[AnalysisReport] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> RiskScore:
        """Assess the risk of a vulnerability finding.

        Args:
            finding: The vulnerability finding.
            analysis: Optional detailed analysis report.
            context: Optional environmental context (e.g., data sensitivity, exposure).

        Returns:
            RiskScore with comprehensive risk assessment.
        """
        cache_key = finding.id
        if cache_key in self._risk_cache:
            return self._risk_cache[cache_key]

        base_cvss = analysis.cvss_score if analysis else self._estimate_cvss(finding)
        context = context or {}

        # Calculate environmental CVSS (modified by context)
        env_cvss = self._calculate_environmental_cvss(base_cvss, context)

        # Exploitability score
        exploitability = self._assess_exploitability(finding, context)

        # Remediation effort
        effort = self._estimate_remediation_effort(finding, analysis)

        # Business impact
        impact = self._assess_business_impact(finding, context)

        # Attack complexity
        complexity = self._assess_attack_complexity(finding)

        # Priority calculation
        priority = self._calculate_priority(env_cvss, exploitability, impact)

        # Recommendation
        recommendation = self._generate_recommendation(
            priority, effort, impact, finding
        )

        risk = RiskScore(
            base_cvss=base_cvss,
            environmental_cvss=env_cvss,
            exploitability_score=exploitability,
            remediation_effort=effort,
            business_impact=impact,
            attack_complexity=complexity,
            priority=priority,
            recommendation=recommendation,
        )

        self._risk_cache[cache_key] = risk
        return risk

    def assess_batch(
        self,
        findings: List[Finding],
        analyses: Optional[Dict[str, AnalysisReport]] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[Tuple[Finding, RiskScore]]:
        """Assess multiple vulnerabilities and sort by priority.

        Args:
            findings: List of findings.
            analyses: Optional dict of finding_id -> AnalysisReport.
            context: Optional environmental context.

        Returns:
            List of (finding, risk_score) tuples sorted by priority.
        """
        assessed = []
        for finding in findings:
            analysis = analyses.get(finding.id) if analyses else None
            risk = self.assess(finding, analysis, context)
            assessed.append((finding, risk))

        # Sort by priority (1 = highest)
        assessed.sort(key=lambda x: x[1].priority)
        return assessed

    def get_priority_summary(
        self,
        assessed: List[Tuple[Finding, RiskScore]],
    ) -> Dict[str, Any]:
        """Generate a priority summary from assessed findings.

        Args:
            assessed: List of (finding, risk) tuples.

        Returns:
            Summary dictionary with priority breakdown.
        """
        if not assessed:
            return {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}

        return {
            "total": len(assessed),
            "critical": sum(1 for _, r in assessed if r.priority == 1),
            "high": sum(1 for _, r in assessed if r.priority == 2),
            "medium": sum(1 for _, r in assessed if r.priority == 3),
            "low": sum(1 for _, r in assessed if r.priority >= 4),
            "average_cvss": sum(r.base_cvss for _, r in assessed) / len(assessed),
            "top_priorities": [
                {
                    "id": f.id,
                    "title": f.title,
                    "priority": r.priority,
                    "cvss": r.base_cvss,
                    "effort": r.remediation_effort,
                }
                for f, r in assessed[:5]
            ],
            "estimated_total_effort": self._estimate_total_effort(assessed),
        }

    @staticmethod
    def _estimate_cvss(finding: Finding) -> float:
        """Estimate CVSS score from severity string.

        Args:
            finding: Finding with severity string.

        Returns:
            Estimated CVSS score.
        """
        mapping = {
            "critical": 9.5,
            "high": 7.5,
            "medium": 5.0,
            "low": 2.5,
            "info": 0.5,
        }
        return mapping.get(finding.severity, 5.0)

    @staticmethod
    def _calculate_environmental_cvss(
        base_cvss: float,
        context: Dict[str, Any],
    ) -> float:
        """Adjust CVSS score based on environmental context.

        Args:
            base_cvss: Base CVSS score.
            context: Environmental context dictionary.

        Returns:
            Adjusted CVSS score.
        """
        modifiers = 0.0

        # Data sensitivity
        if context.get("data_sensitivity") == "pii":
            modifiers += 1.0
        elif context.get("data_sensitivity") == "financial":
            modifiers += 1.5
        elif context.get("data_sensitivity") == "health":
            modifiers += 2.0

        # Exposure level
        if context.get("exposure") == "public":
            modifiers += 1.0
        elif context.get("exposure") == "authenticated":
            modifiers -= 0.5
        elif context.get("exposure") == "internal":
            modifiers -= 1.0

        # Auth required
        if context.get("requires_auth"):
            modifiers -= 0.5

        adjusted = base_cvss + modifiers
        return max(0.0, min(10.0, adjusted))

    @staticmethod
    def _assess_exploitability(
        finding: Finding,
        context: Dict[str, Any],
    ) -> float:
        """Assess exploitability on a 0-10 scale.

        Args:
            finding: Finding to assess.
            context: Environmental context.

        Returns:
            Exploitability score (0-10).
        """
        score = 5.0  # Baseline

        # Known exploit patterns
        if finding.detection_method == "fuzzing":
            score += 1.0  # Fuzzing findings are often reproducible
        if finding.proof_of_concept:
            score += 1.5  # Has PoC = more exploitable

        # Severity-based adjustment
        if finding.severity == "critical":
            score += 2.0
        elif finding.severity == "high":
            score += 1.0

        # Auth required
        if context.get("requires_auth"):
            score -= 2.0

        # Network proximity
        if context.get("network_proximity") == "remote":
            score += 1.0
        elif context.get("network_proximity") == "local":
            score -= 1.0

        return max(0.0, min(10.0, score))

    @staticmethod
    def _estimate_remediation_effort(
        finding: Finding,
        analysis: Optional[AnalysisReport],
    ) -> str:
        """Estimate remediation effort based on vulnerability type.

        Args:
            finding: Finding to assess.
            analysis: Optional analysis for context.

        Returns:
            Effort estimate string.
        """
        if analysis and analysis.remediation_steps:
            step_count = len(analysis.remediation_steps)
            if step_count > 5:
                return "days"
            elif step_count > 3:
                return "hours"
            else:
                return "minutes"

        # Heuristic based on vulnerability type
        if finding.owasp_category:
            category = finding.owasp_category.lower()
            if "injection" in category or "cryptographic" in category:
                return "hours"
            elif "misconfiguration" in category:
                return "minutes"
            elif "access control" in category:
                return "hours"

        return "hours"

    @staticmethod
    def _assess_business_impact(
        finding: Finding,
        context: Dict[str, Any],
    ) -> str:
        """Assess business impact of the vulnerability.

        Args:
            finding: Finding to assess.
            context: Business context.

        Returns:
            Impact level string.
        """
        if finding.severity == "critical":
            if context.get("data_sensitivity") in ("pii", "financial", "health"):
                return "critical"
            return "high"
        elif finding.severity == "high":
            return "high"
        elif finding.severity == "medium":
            return "medium"
        else:
            return "low"

    @staticmethod
    def _assess_attack_complexity(finding: Finding) -> str:
        """Assess the complexity required to exploit.

        Args:
            finding: Finding to assess.

        Returns:
            Complexity level string.
        """
        if finding.proof_of_concept:
            return "low"
        if finding.confidence > 0.8:
            return "low"
        elif finding.confidence > 0.5:
            return "medium"
        return "high"

    @staticmethod
    def _calculate_priority(
        env_cvss: float,
        exploitability: float,
        business_impact: str,
    ) -> int:
        """Calculate priority (1-5, 1 = highest).

        Args:
            env_cvss: Environmental CVSS score.
            exploitability: Exploitability score.
            business_impact: Business impact string.

        Returns:
            Priority level 1-5.
        """
        impact_score = {"critical": 10, "high": 8, "medium": 5, "low": 2}.get(
            business_impact, 5
        )
        combined = (env_cvss * 0.4 + exploitability * 0.3 + impact_score * 0.3)

        if combined >= 8.0:
            return 1
        elif combined >= 6.0:
            return 2
        elif combined >= 4.0:
            return 3
        elif combined >= 2.0:
            return 4
        return 5

    @staticmethod
    def _generate_recommendation(
        priority: int,
        effort: str,
        impact: str,
        finding: Finding,
    ) -> str:
        """Generate actionable recommendation based on risk assessment.

        Args:
            priority: Priority level.
            effort: Remediation effort.
            impact: Business impact.
            finding: Original finding.

        Returns:
            Recommendation string.
        """
        if priority == 1:
            return (
                f"CRITICAL: Remediate '{finding.title}' immediately ({effort} effort). "
                f"This issue poses {impact} business impact and should be "
                f"addressed within 24 hours."
            )
        elif priority == 2:
            return (
                f"HIGH: Schedule remediation for '{finding.title}' within this sprint "
                f"({effort} effort expected). Business impact is {impact}."
            )
        elif priority == 3:
            return (
                f"MEDIUM: Plan remediation for '{finding.title}' in the next sprint "
                f"({effort} effort). Monitor for any changes in exposure."
            )
        elif priority == 4:
            return (
                f"LOW: Track '{finding.title}' in the backlog. "
                f"Remediate during next maintenance window."
            )
        return (
            f"INFO: Note '{finding.title}'. No immediate action required "
            f"but document for future reference."
        )

    @staticmethod
    def _estimate_total_effort(
        assessed: List[Tuple[Finding, RiskScore]],
    ) -> str:
        """Estimate total remediation effort.

        Args:
            assessed: List of (finding, risk) tuples.

        Returns:
            Total effort estimate string.
        """
        effort_hours = {"minutes": 0.25, "hours": 2.0, "days": 8.0, "weeks": 40.0}
        total = 0.0
        for _, risk in assessed:
            total += effort_hours.get(risk.remediation_effort, 1.0)

        if total < 1:
            return "less than 1 hour"
        elif total < 8:
            return f"~{int(total)} hours"
        elif total < 40:
            return f"~{int(total / 8)} days"
        else:
            return f"~{int(total / 40)} weeks"

    def clear_cache(self) -> None:
        """Clear the risk assessment cache."""
        self._risk_cache.clear()
