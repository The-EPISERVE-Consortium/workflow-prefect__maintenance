"""Masks secrets in everything the flow releases. This lowers the risk; it is no guarantee."""
import json
import subprocess
from dataclasses import replace

LEAKS = 42  # own exit code: gitleaks' default 1 also means "broken config"
WITHHELD = "output withheld: sanitizing failed"


class SanitizeError(Exception):
    pass


def gitleaks_found(text: str, gitleaks: str = "gitleaks", timeout: int = 30) -> list:
    """The secrets gitleaks sees. The report holds them in clear text: memory only."""
    command = [gitleaks, "stdin", "--no-banner", "--log-level", "error",
               "--ignore-gitleaks-allow", "--exit-code", str(LEAKS),
               "--report-format", "json", "--report-path", "-"]
    try:
        done = subprocess.run(command, input=text.encode(), capture_output=True, timeout=timeout)
        if done.returncode == 0:
            return []
        if done.returncode != LEAKS:
            raise SanitizeError(f"gitleaks exit {done.returncode}")
        found = [entry["Secret"] for entry in json.loads(done.stdout)]
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError) as exc:
        # from None: the original exception can carry the report
        raise SanitizeError(type(exc).__name__) from None
    if not found or not all(s and s in text for s in found):
        raise SanitizeError("a reported secret cannot be located")
    return found


class Sanitizer:
    def __init__(self, secrets: list, gitleaks: str = "gitleaks", timeout: int = 30):
        self.secrets = [s for s in secrets if s]
        self.gitleaks, self.timeout = gitleaks, timeout

    def _found(self, text: str) -> list:
        return gitleaks_found(text, self.gitleaks, self.timeout)

    def clean_all(self, texts: list) -> list:
        """One gitleaks call for all texts."""
        found = self._found("\n\n".join(texts))
        if not all(any(s in text for text in texts) for s in found):
            raise SanitizeError("a reported secret spans several texts")
        masks = sorted(found + self.secrets, key=len, reverse=True)
        cleaned = []
        for text in texts:
            for secret in masks:
                text = text.replace(secret, "***")
            cleaned.append(text)
        return cleaned

    def clean(self, text: str) -> str:
        return self.clean_all([text])[0]

    def tested(self, items: list) -> list:
        """The listed items, cleaned; one that cannot be cleaned keeps only its result."""
        def cleaned(batch):
            texts = self.clean_all([t for i in batch for t in (i.subject, i.detail)])
            return [replace(i, subject=texts[2 * n], detail=texts[2 * n + 1]) for n, i in enumerate(batch)]

        try:
            return cleaned(items) if items else []
        except SanitizeError:
            pass
        out = []
        for item in items:
            try:
                out += cleaned([item])
            except SanitizeError:
                out.append(replace(item, subject="(withheld)", detail=WITHHELD))
        return out

    def findings(self, findings: list) -> tuple:
        """Returns (cleaned findings, withheld). One call for all; if that fails, one per finding,
        so that only the findings that cannot be cleaned are withheld."""
        if not findings:
            return [], False
        try:
            return self._cleaned(findings), False
        except SanitizeError:
            pass
        cleaned, withheld = [], False
        for f in findings:
            try:
                cleaned += self._cleaned([f])
            except SanitizeError:
                cleaned.append(replace(f, subject="(withheld)", message=WITHHELD, details=[]))
                withheld = True
        return cleaned, withheld

    def _cleaned(self, findings: list) -> list:
        texts = self.clean_all([t for f in findings for t in (f.subject, f.message, json.dumps(f.details))])
        try:
            return [replace(f, subject=texts[3 * i], message=texts[3 * i + 1], details=json.loads(texts[3 * i + 2]))
                    for i, f in enumerate(findings)]
        except ValueError:  # a mask cut the JSON
            raise SanitizeError("details could not be cleaned") from None
