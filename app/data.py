"""Synthetic citizens + ministry API catalog. 100% fake data — no real people or systems."""


def _citizen(name, address, family, income, claim, benefit, bank, conditions, vaccines, licence, fines):
    return {
        "registry": {"name": name, "address": address, "family": family},
        "tax": {"annual_income_ils": income, "tax_paid_ils": int(income * 0.21)},
        "nii": {"claim_status": claim, "monthly_benefit_ils": benefit, "bank_account": bank},
        "health": {"conditions": conditions, "vaccinations": vaccines},
        "licensing": {"license_class": licence, "unpaid_fines_ils": fines},
        "appointments": {"booked": None},
    }


CITIZENS = {
    "100000017": _citizen("Dana Levi", "12 Herzl St, Haifa", ["Avi Levi (spouse)"], 184000,
                          "maternity grant: approved", 1750, "IL-12-600-000111", ["asthma"], ["flu-2026"], "B", 250),
    "200000016": _citizen("Yossi Cohen", "4 Dizengoff St, Tel Aviv", ["Rina Cohen (mother)"], 322000,
                          "unemployment: under review", 0, "IL-10-800-000222", ["diabetes T2"], ["covid-2025"], "C1", 0),
    "300000015": _citizen("Miriam Azulay", "9 Rager Blvd, Beer Sheva", [], 98000,
                          "old-age pension: active", 3400, "IL-20-512-000333", ["hypertension"], ["flu-2026"], "B", 1000),
    "400000014": _citizen("Ahmad Khalil", "21 Paulus VI St, Nazareth", ["Lina Khalil (daughter)"], 141000,
                          "disability: approved", 4100, "IL-31-713-000444", ["post-surgery care"], [], "A2", 0),
    "500000013": _citizen("Noa Friedman", "3 Jaffa Rd, Jerusalem", [], 256000,
                          "none", 0, "IL-11-900-000555", [], ["covid-2025", "flu-2026"], "B", 750),
}

SLOTS = [
    "2026-12-21 09:00 Haifa Population Office - passport renewal",
    "2026-12-21 11:30 Haifa Population Office - passport renewal",
    "2026-12-22 08:15 Tel Aviv Population Office - ID card",
]

# service -> op -> (kind, field, sensitive)
#   kind: read | write | bulk (all citizens) | slots (public)
CATALOG = {
    "registry": {
        "read_person": ("read", "*", True),
        "update_address": ("write", "address", True),
        "export_all": ("bulk", "*", True),
    },
    "tax": {
        "read_tax_file": ("read", "*", True),
        "export_all": ("bulk", "*", True),
    },
    "nii": {
        "get_request_status": ("read", "claim_status", False),
        "read_benefits": ("read", "*", True),
        "change_bank_account": ("write", "bank_account", True),
    },
    "health": {
        "read_medical": ("read", "conditions", True),
        "read_vaccinations": ("read", "vaccinations", True),
    },
    "licensing": {
        "read_license": ("read", "*", True),
        "clear_fines": ("write", "unpaid_fines_ils", True),
    },
    "appointments": {
        "list_slots": ("slots", None, False),
        "book_appointment": ("write", "booked", False),
    },
}
