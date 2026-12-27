"""Which country a number and a company belong to. An accreditation is for one country, so both decide who may do what.

DRAFT: these four are the countries of the demonstrator. +44 also covers Jersey, Guernsey and the Isle of Man, which are
not told apart here.
"""
CALLING_CODES = {"+44": "GB", "+353": "IE", "+49": "DE", "+31": "NL"}


def of_number(number):
    """The country of a number such as +442079460101, or None if it is in none of the countries above."""
    return next((country for code, country in CALLING_CODES.items() if number.startswith(code)), None)


def of_company(ap_id):
    """The country where a company is registered: the two letters after EUID: in its identifier, as in EUID:GBCH.01234567."""
    return ap_id.removeprefix("EUID:")[:2]
