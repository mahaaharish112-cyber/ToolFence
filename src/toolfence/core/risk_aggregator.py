"""Deterministic aggregation of security risk signals."""

from collections.abc import Iterable

from toolfence.core.enums import SignalSource
from toolfence.core.models import RiskSignal


class RiskAggregator:
    """Calculate a deterministic risk score from security signals.

    The highest individual deterministic signal establishes the base score.
    Additional independent deterministic sources contribute a small bonus.

    Machine-learning signals are deliberately excluded. ML is supplementary
    and must not independently control security decisions.
    """

    MAX_SCORE = 100
    SOURCE_DIVERSITY_BONUS = 5
    MAX_DIVERSITY_BONUS = 15

    EXCLUDED_SOURCES = frozenset(
        {
            SignalSource.MACHINE_LEARNING,
        }
    )

    def aggregate(
        self,
        signals: Iterable[RiskSignal],
    ) -> int:
        """Return an aggregated risk score between 0 and 100."""

        deterministic_signals = tuple(
            signal for signal in signals if signal.source not in self.EXCLUDED_SOURCES
        )

        if not deterministic_signals:
            return 0

        base_score = max(signal.score for signal in deterministic_signals)

        independent_sources = {signal.source for signal in deterministic_signals}

        additional_sources = max(
            0,
            len(independent_sources) - 1,
        )

        diversity_bonus = min(
            additional_sources * self.SOURCE_DIVERSITY_BONUS,
            self.MAX_DIVERSITY_BONUS,
        )

        return min(
            base_score + diversity_bonus,
            self.MAX_SCORE,
        )
