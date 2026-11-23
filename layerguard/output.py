"""Printing alerts nicely in the terminal."""
import sys
from collections import Counter

from .engine import Sink

# ANSI colour codes (only used when printing to a real terminal)
COLOURS = {"high": "\033[91m", "medium": "\033[93m", "low": "\033[96m"}
BOLD, RESET = "\033[1m", "\033[0m"


class TerminalPrinter(Sink):
    """An engine "sink" that prints each new alert, and a summary at the end."""

    def __init__(self, stream=None):
        self.stream = stream or sys.stdout
        self.colour = hasattr(self.stream, "isatty") and self.stream.isatty()

    def _paint(self, text, code):
        return f"{code}{text}{RESET}" if self.colour else text

    def _print(self, text=""):
        print(text, file=self.stream, flush=True)

    def alert_raised(self, alert):
        level = self._paint(f"[{alert.severity.upper()}]", COLOURS.get(alert.severity, ""))
        name = self._paint(alert.attack.upper(), BOLD)
        self._print(f"{level} {alert.time_iso}  {name}  ({alert.layer})")
        self._print(f"    source : {alert.source}")
        self._print(f"    target : {alert.target}")
        self._print(f"    rule   : {alert.rule}")
        self._print(f"    why    : {alert.explanation}")
        self._print()

    def finished(self, alerts):
        self._print("=" * 72)
        if not alerts:
            self._print("Summary: no alerts. No attack patterns matched the rules.")
            return
        per_attack = Counter(a.attack for a in alerts)
        self._print(f"Summary: {len(alerts)} alert(s): "
                    + ", ".join(f"{name} x{n}" for name, n in per_attack.items()))
        self._print("Final state of each alert (repeats were grouped, peak values kept):")
        for a in alerts:
            self._print(f"  - [{a.severity}] {a.attack} {a.source} -> {a.target}: "
                        f"{a.explanation} (repeated {a.repeat_count}x)")
