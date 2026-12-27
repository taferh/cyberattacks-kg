import io
import json
from pathlib import Path

import pytest

from cyberkg.converters import CONVERTERS
from cyberkg.rdf12 import write_ntriples12

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def to_lines(batch) -> list[str]:
    buf = io.StringIO()
    write_ntriples12(batch, buf)
    return buf.getvalue().splitlines(keepends=True)


@pytest.fixture
def batches():
    return {
        "kev": CONVERTERS["kev"](load("kev.json"), retrieved="2026-12-18"),
        "attack-stix": CONVERTERS["attack-stix"](load("attack-stix.json"), retrieved="2026-12-18"),
        "misp-threat-actor": CONVERTERS["misp-threat-actor"](load("misp-threat-actor.json"), retrieved="2026-12-18"),
        "leaksite": CONVERTERS["leaksite"](load("leaksite.json"), tracker="testtracker", retrieved="2026-12-18"),
    }


class FakeLLM:
    """Answers extraction calls from recorded answers, keyed by the article URL in the prompt."""

    model = "fake-model"

    def __init__(self):
        self.answers = load("llm-answers.json")
        self.usage = {"calls": 0}

    def __call__(self, system, user, schema):
        self.usage["calls"] += 1
        if "decisions" in schema["properties"]:  # triage: keep everything
            return {"decisions": []}
        for url, answer in self.answers.items():
            if url in user:
                return answer
        return {"incidents": []}


def articles():
    from cyberkg.extract import Article
    return [Article(**a) for a in load("articles.json")]
