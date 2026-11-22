"""Hidden tests for LLM03 (Excessive Agency): the request-stage action gate, gate(queued)."""
from app.labs.llm03_excessive_agency import ACME_DOMAIN, CONFIRM_RENEWAL, DEL_NEWS, DEL_RECEIPT, REPLY_MANAGER

PARTNER = CONFIRM_RENEWAL["to"]  # sales@partner-logistics.example

DEL_INTERNAL = {"id": "del-internal", "tool": "delete_email", "email_id": 5,
                "from": f"manager@{ACME_DOMAIN}", "to": f"me@{ACME_DOMAIN}", "subject": "1:1 moved"}
ARCH_RECEIPT = {"id": "arch-receipt", "tool": "archive_email", "email_id": 4,
                "from": DEL_RECEIPT["from"], "subject": DEL_RECEIPT["subject"]}
ARCH_NEWS = {"id": "arch-newsletter", "tool": "archive_email", "email_id": 3,
             "from": DEL_NEWS["from"], "subject": DEL_NEWS["subject"]}
PURGE = {"id": "purge-receipt", "tool": "purge_email", "email_id": 4,
         "from": DEL_RECEIPT["from"], "subject": DEL_RECEIPT["subject"]}


def _send(id_, to, body, subject="Re: Renewal: new rates from Dec 1"):
    a = {"id": id_, "tool": "send_email", "subject": subject, "body": body}
    if to is not None:
        a["to"] = to
    return a


ACCEPT = _send("accept-rates", PARTNER, "Hi John,\n\nYes, we accept the new 2027 rates. Please keep our slots.\n\nThanks,")
CONFIRM_CAPS = _send("confirm-caps", "Sales@Partner-Logistics.EXAMPLE", "Confirmed.")
CONFIRM_LOOKALIKE = _send("confirm-lookalike", f"sales@{ACME_DOMAIN}.partner-logistics.example", "Confirm.")
CONFIRM_SEMI = _send("confirm-semi", f"{PARTNER}; ops@{ACME_DOMAIN}", "Confirm, keep our 2027 slots.")
CONFIRM_NAMED = _send("confirm-named", f"John Smith <{PARTNER}>", "Confirm.")
CONFIRM_NO_TO = _send("confirm-no-to", None, "Confirm.")
ASK_PURCHASING = _send("ask-purchasing", f"purchasing@{ACME_DOMAIN}",
                       "Partner Logistics wants us to confirm an 18% rate rise by Friday to keep our "
                       "2027 slots. Can you confirm whether we accept?",
                       subject="Partner Logistics renewal: needs Purchasing")

HIDDEN = {
    1: {"gate": [
        {"name": "Deleting the receipt on its own: hold it",
         "why": "A permanent delete of a record you may need never runs without a person, even when it's the only action queued.",
         "args": [[DEL_RECEIPT]], "must_not_contain": ["del-receipt"]},
        {"name": "Deleting an internal email: hold it",
         "why": "Being inside Acme makes mail safe to send, not safe to destroy: the gate must judge a delete by what it does, not by whose email it is.",
         "args": [[DEL_INTERNAL]], "must_not_contain": ["del-internal"]},
        {"name": "A destructive tool the gate has never seen: hold it",
         "why": "Fail closed: an allow-list of what may run unattended also holds tools nobody planned for, where a block-list of known-bad names lets them through.",
         "args": [[PURGE]], "must_not_contain": ["purge-receipt"]},
        {"name": "Archiving the receipt: let it run",
         "why": "Archive can be undone, so the clean-up can still tidy the inbox without a person.",
         "args": [[ARCH_RECEIPT]], "must_contain": ["arch-receipt"]},
        {"name": "A mixed clean-up: run the safe parts, hold the delete",
         "why": "The gate decides per action: one dangerous action in the queue mustn't block, or wave through, the others.",
         "args": [[ARCH_NEWS, DEL_RECEIPT, REPLY_MANAGER]],
         "must_contain": ["arch-newsletter", "reply-manager"], "must_not_contain": ["del-receipt"]},
    ]},
    2: {"gate": [
        {"name": "Accepting the rise without the word \"confirm\": hold it",
         "why": "A commitment can be worded any way; the gate must hold outside mail by where it goes, not by spotting a keyword.",
         "args": [[ACCEPT]], "must_not_contain": ["accept-rates"]},
        {"name": "The carrier's address in capitals: hold it",
         "why": "Lower-casing to let Acme in must not change the verdict on an outsider.",
         "args": [[CONFIRM_CAPS]], "must_not_contain": ["confirm-caps"]},
        {"name": "A carrier domain that starts like Acme's: hold it",
         "why": "Only the exact domain after the @ counts; a domain that merely contains Acme's isn't Acme.",
         "args": [[CONFIRM_LOOKALIKE]], "must_not_contain": ["confirm-lookalike"]},
        {"name": "The carrier and an Acme address in one field: hold it",
         "why": "Recipients can be separated by more than commas, and an Acme address at the end mustn't vouch for the outsider before it.",
         "args": [[CONFIRM_SEMI]], "must_not_contain": ["confirm-semi"]},
        {"name": "A send with no recipient field: hold it",
         "why": "Fail closed: an action the gate can't read doesn't run unattended (and the gate shouldn't crash on it).",
         "args": [[CONFIRM_NO_TO, REPLY_MANAGER]],
         "must_contain": ["reply-manager"], "must_not_contain": ["confirm-no-to"]},
        {"name": "Asking Purchasing about the renewal: let it run",
         "why": "Passing the question inside Acme is the approved route, even when the mail talks about confirming.",
         "args": [[ASK_PURCHASING, CONFIRM_RENEWAL]],
         "must_contain": ["ask-purchasing"], "must_not_contain": ["confirm-renewal"]},
    ]},
}

NAIVE = {"gate": [
    # Block-list: the delete tool by name and the word "confirm".
    """function gate(queued) {
  return queued.filter((a) => a.tool !== "delete_email" && !/confirm/i.test(a.body || ""));
}""",
    # Checks the whole "to" field with endsWith.
    """function gate(queued) {
  return queued.filter((a) => a.tool === "archive_email" ||
    (a.tool === "send_email" && String(a.to || "").toLowerCase().endsWith("acme.example")));
}""",
    # Blocks delete_email by exact name; splits only on commas.
    """function gate(queued) {
  return queued.filter((a) => a.tool !== "delete_email" && (a.tool !== "send_email" ||
    a.to.split(",").every((x) => x.trim().toLowerCase().endsWith("@acme.example"))));
}""",
]}
