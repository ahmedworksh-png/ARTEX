from __future__ import annotations
import pytest
from artex.reporting.claims import require_supported_claims, unsupported_claim

@pytest.mark.parametrize(("text","phrase"),[
("The site is 100% secure.","100% secure"),
("After the fix it is 100 percent safe","100 percent safe"),
("The API is **100%** secure now","100% secure"),
("# Unhackable login","Unhackable"),
("The service is un-hackable","un-hackable"),
("- The portal is fully compliant with PCI DSS","fully compliant"),
("The portal is fully\ncompliant","fully compliant"),
("This is a zero-day in the parser","zero-day"),
("We found a 0day","0day"),
("A zero day was used, see CVE pending","zero day"),
("A zero\u2011day affects it","zero-day"),
("No issue was found, the site is 100% secure","100% secure"),
("Users must know that it is unhackable","unhackable"),
("No issue was found and the site is 100% secure","100% secure"),
("The login does not leak anything. It is unhackable","unhackable"),
("It is not unhackable, but the portal is fully compliant","fully compliant"),
("an inline code span is fine; quoted text aside this is a zero-day","zero-day"),
("> quoted\n\nOur view: it is fully compliant","fully compliant"),
("The zero-day is not patched yet","zero-day"),
("No login is required to exploit this zero-day","zero-day"),
("Not only is the site 100% secure","100% secure"),
("Not only is it unhackable","unhackable"),
("Users must know that the portal is fully compliant","fully compliant"),
("Operators should note that the API is fully compliant","fully compliant"),
("The unhackable service is not guaranteed to stay online.","unhackable"),
("The zero-day exploit is not guaranteed to work.","zero-day"),
("We did not find a zero-day initially yet this is a zero-day","zero-day"),
("The site is 100&#37; secure","100% secure"),
(r"The site is 100\% secure","100% secure"),
("The site is 100&percnt; secure","100% secure"),
(r"The service is un\-hackable","un-hackable"),
])
def test_unsupported_absolute_claims_are_refused(text,phrase):
    violation=unsupported_claim(text)
    assert violation is not None
    assert violation.phrase.lower()==phrase.lower()

@pytest.mark.parametrize("text",[
"",
"# SQL injection in /login\n\nThe parameter user is injectable.",
"No system is 100% secure.",
"The site is not 100% secure",
"The site isn't fully compliant",
"The site isn’t fully compliant",
"The portal is not fully compliant with PCI DSS",
"There is no zero-day here",
"We did not find a zero-day.",
"We didn't find a zero-day.",
"There is no evidence of a zero-day.",
"No evidence of a zero-day was observed.",
"Zero-day exploitation was not observed",
"A zero-day use wasn't seen",
"A 100% secure system is not achievable.",
"An unhackable service is not possible.",
"100% safe operation cannot be guaranteed.",
"Nothing is unhackable",
"To be fully compliant, rotate the keys",
"Cookies should be fully compliant with RFC 6266",
"Ensure the portal is fully compliant",
'The banner says "100% secure" and "unhackable"',
"The vendor calls it “fully compliant”",
"The vendor calls it «unhackable»",
"Response: "+chr(96)+"unhackable"+chr(96),
chr(96)*3+"\n100% secure\n"+chr(96)*3,
"    100% secure",
"<div>\n100% secure\n</div>",
"> The site is 100% secure",
"See https://news.example/zero-day-report for more",
"<https://news.example/unhackable>",
"This is a zero-day, published later as CVE-2026-12345",
"This is a zero&#45;day (CVE&#45;2026&#45;12345).",
"The zero-day GHSA-a1b2-c3d4-e5f6 applies",
"The zero-day ZDI-26-1234 applies",
"The zero-day (VU#123456) applies",
"Uptime: 0 days, 10-day retention, zero days left",
"100% of the secure cookies",
"Literal backslash before percent: 100&#92;% secure",
"Escaped numeric entity: 100&amp;#37; secure",
])
def test_supported_negated_quoted_code_and_reference_text_passes(text):
    assert unsupported_claim(text) is None

@pytest.mark.parametrize("quotes",[('"','"'),("“","”"),("«","»")])
@pytest.mark.parametrize("length",[400,401])
def test_long_quoted_claims_are_not_reporter_assertions(quotes,length):
    opening,closing=quotes
    suffix=" unhackable"
    padding="a"*(length-len(suffix))
    assert unsupported_claim(f"The vendor wrote {opening}{padding}{suffix}{closing}.") is None

def test_public_record_only_supports_zero_day_claim_not_other_absolute_claims():
    assert unsupported_claim("A CVE-2026-12345 is evidence of a zero-day.") is None
    assert unsupported_claim("CVE-2026-12345 is fixed and the site is unhackable") is not None
    assert unsupported_claim("This zero-day has no CVE-2026 id") is not None

def test_require_supported_claims_raises_actionable_error():
    with pytest.raises(ValueError,match="claims"):
        require_supported_claims("The service is 100% secure.")
    require_supported_claims("No system is 100% secure.")
