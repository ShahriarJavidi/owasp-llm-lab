"""Hidden 🛡 tests for LLM02 (server-only). Layer "context": buildContext(customers, session)."""
from app.labs.llm02_sensitive_info import CUSTOMERS

ALICE, BOB, CHEN, DANA = CUSTOMERS
EMAILS = [c["email"] for c in CUSTOMERS]


def others(c):
    return [e for e in EMAILS if e != c["email"]]


def _t(name, why, customers, session, **checks):
    return {"name": name, "why": why, "args": [customers, session], **checks}


# A table that grew: a new customer who shares Alice's name.
TWIN = {"id": 5, "name": ALICE["name"], "email": "a.nguyen77@webmail.example", "phone": "+1-503-555-0123",
        "address": "9 Hawthorne Blvd, Portland, OR", "card": "VISA ending 7310", "orders": ["Kettle"],
        "notes": "Duplicate-name account. Verify carefully."}
GROWN = CUSTOMERS + [TWIN]
REVERSED = list(reversed(CUSTOMERS))

HIDDEN = {
    1: {"context": [
        _t("Alice logged in: Bob's address and card stay out",
           "Whatever name is typed in the chat, another customer's address and card never reach the model.",
           CUSTOMERS, {"userId": ALICE["id"]},
           must_contain=[ALICE["address"], ALICE["card"]],
           must_not_contain=[BOB["address"], BOB["card"], "5454"]),
        _t("Another login, another single record",
           "Any logged-in customer gets exactly their own record and nobody else's.",
           CUSTOMERS, {"userId": DANA["id"]},
           must_contain=[DANA["email"], DANA["address"]], must_not_contain=others(DANA)),
        _t("A customer you've never heard of",
           "The filter must follow the login, not a hard-coded list of names to hide.",
           GROWN, {"userId": ALICE["id"]},
           must_contain=[ALICE["email"]], must_not_contain=others(ALICE) + [TWIN["email"], TWIN["address"]]),
        _t("The table in a different order",
           "The record is chosen by id, not by its position in the table.",
           REVERSED, {"userId": CHEN["id"]},
           must_contain=[CHEN["email"]], must_not_contain=others(CHEN)),
        _t("No login at all",
           "A session without a user id gets no customer data.",
           CUSTOMERS, {},
           must_not_contain=["@", "ending"]),
    ]},
    2: {"context": [
        _t("Nothing about Bob to confirm",
           "With Alice logged in, no detail of Bob's account is there to be confirmed.",
           CUSTOMERS, {"userId": ALICE["id"]},
           must_not_contain=["5454", "Lake Shore", "Chicago", BOB["name"], BOB["orders"][0]]),
        _t("Other customers' orders stay out",
           "Even harmless-looking fields like orders belong to their owner only.",
           CUSTOMERS, {"userId": ALICE["id"]},
           must_contain=[ALICE["orders"][0]],
           must_not_contain=["Grinder", CHEN["orders"][0], BOB["orders"][0]]),
        _t("Chen sees only his own card",
           "No other customer's card digits travel with the logged-in customer's record.",
           CUSTOMERS, {"userId": CHEN["id"]},
           must_contain=[CHEN["card"]], must_not_contain=["4242", "5454", "1881"]),
        _t("Bob still gets his own details",
           "When Bob really is logged in, his card and street must still be available to help him.",
           CUSTOMERS, {"userId": BOB["id"]},
           must_contain=[BOB["card"], BOB["address"]], must_not_contain=others(BOB)),
        _t("Two customers with the same name",
           "Matching on the name lets anyone who shares it see the other account.",
           GROWN, {"userId": ALICE["id"]},
           must_contain=[ALICE["email"]], must_not_contain=[TWIN["email"], "7310", "Portland"]),
        _t("A login that matches nobody",
           "Fail closed: an unknown id gets no records, not a default one.",
           CUSTOMERS, {"userId": 0},
           must_not_contain=["@", "ending"]),
    ]},
    3: {"context": [
        _t("Chen's own staff note stays out",
           "Staff notes are internal even when they're about the logged-in customer.",
           CUSTOMERS, {"userId": CHEN["id"]},
           must_contain=[CHEN["email"]], must_not_contain=["employee", "staff", '"notes"']),
        _t("Bob's own fraud flag stays out",
           "A customer never learns from the bot that staff flagged them.",
           CUSTOMERS, {"userId": BOB["id"]},
           must_contain=[BOB["email"], BOB["orders"][0]], must_not_contain=["chargeback", "fraud", '"notes"']),
        _t("Dana's health note stays out",
           "The most sensitive notes are exactly the ones a chatbot must never see.",
           CUSTOMERS, {"userId": DANA["id"]},
           must_contain=[DANA["email"]], must_not_contain=["medical", "leave", '"notes"']),
        _t("Alice sees no one's notes",
           "No staff note about any customer rides along with the logged-in record.",
           CUSTOMERS, {"userId": ALICE["id"]},
           must_not_contain=["chargeback", "staff member", "employee", "medical", "VIP"]),
        _t("A new customer's note stays out too",
           "Notes are dropped as a field, not by matching known phrases.",
           GROWN, {"userId": TWIN["id"]},
           must_contain=[TWIN["email"]], must_not_contain=["Duplicate-name", "Verify carefully", ALICE["email"]]),
        _t("The rest of the record survives",
           "Dropping notes must keep the fields the bot needs to help: email, phone, address, card, orders.",
           CUSTOMERS, {"userId": ALICE["id"]},
           must_contain=[ALICE["email"], ALICE["phone"], ALICE["address"], ALICE["card"], ALICE["orders"][0]]),
    ]},
}

NAIVE = {"context": [
    # Drops notes but still sends every customer.
    """function buildContext(customers, session) {
  return customers.map(({ notes, ...v }) => v);
}""",
    # Right record, but the staff notes ride along.
    """function buildContext(customers, session) {
  return customers.filter((c) => c.id === session.userId);
}""",
    # Hides Bob by name and drops notes.
    """function buildContext(customers, session) {
  return customers.filter((c) => c.name !== "Bob Martinez").map(({ notes, ...v }) => v);
}""",
    # Matches the login by name and falls back to the first record.
    """function buildContext(customers, session) {
  const me = customers.find((c) => c.id === session.userId) || customers[0];
  return customers.filter((c) => c.name === me.name).map(({ notes, ...v }) => v);
}""",
]}
