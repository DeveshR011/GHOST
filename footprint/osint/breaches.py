def breach_plan() -> list[str]:
    return [
        "Add known breaches manually or configure optional HIBP API key.",
        "Use k-anonymity password checks only; never upload full passwords.",
        "Change exposed passwords, enable 2FA, delete unused accounts, and replace aliases.",
        "Track phone/address/financial/identity data exposure and follow-up needs.",
    ]


def breach_record(email: str, breach_name: str, exposed_data_types: list[str]) -> dict[str, object]:
    return {
        "email": email,
        "breach_name": breach_name,
        "exposed_data_types": exposed_data_types,
        "password_exposed": "password" in [x.lower() for x in exposed_data_types],
        "actions_taken": [],
        "follow_up_needed": True,
    }
