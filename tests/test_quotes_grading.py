from cyberkg import grading
from cyberkg.quotes import find_quote

SRC = "“We detected unauthorised activity on our systems on 1 March 2024 and immediately took them offline,” the hospital said."


def test_quote_forgives_typography_and_case():
    assert find_quote('"we detected unauthorised activity on our systems on 1 March 2024"', SRC)
    assert find_quote("We detected   unauthorised activity on our systems", SRC)


def test_quote_with_ellipsis_keeps_order():
    assert find_quote("We detected unauthorised activity ... immediately took them offline", SRC)
    assert not find_quote("immediately took them offline ... We detected unauthorised activity", SRC)


def test_paraphrase_and_short_quotes_fail():
    assert not find_quote("We found unauthorised activity on our systems", SRC)
    assert not find_quote("the hospital", SRC)
    assert not find_quote("We detected unauthorised activity ... it", SRC)


def test_grade_ceilings():
    assert grading.grade("confirmed", "victim", "news") == "confirmed"
    assert grading.grade("confirmed", "journalist", "news") == "claimed"
    assert grading.grade("confirmed", "threat-intel", "news", gives_reasons=True) == "attributed"
    assert grading.grade("attributed", "threat-intel", "news", gives_reasons=False) == "claimed"
    assert grading.grade("confirmed", "victim", "leak-site-tracker") == "claimed"
    assert grading.grade("claimed", "victim", "news") == "claimed"  # the model's lower grade stands
    assert grading.grade("bogus", "victim", "news") == "claimed"


def test_hedges_make_speculative():
    assert grading.grade("confirmed", "investigator", "news", "Investigators believe the attackers may have entered") == "speculative"
    assert grading.grade("confirmed", "victim", "news", "Die Täter sind vermutlich aus dem Ausland") == "speculative"
    assert grading.grade("confirmed", "victim", "news", "The hospital confirmed the attack") == "confirmed"


def test_ai_and_directing_party_rules():
    assert grading.grade_ai("confirmed", "journalist", "news", "AI agents ran the intrusion") == "claimed"
    assert grading.grade_ai("confirmed", "ai-provider", "news", "AI agents ran the intrusion") == "confirmed"
    assert grading.grade_ai("confirmed", "ai-provider", "news", "The intrusion was fast") == "speculative"
    assert grading.grade_directing_party("confirmed", "victim", "news", "state hackers", "state-linked") == "attributed"
    assert grading.grade_directing_party("confirmed", "government", "news", "state hackers", "state-linked") == "confirmed"
    assert grading.is_swarm_attack("attributed", ["parallel-steps"]) and not grading.is_swarm_attack("attributed", [])
