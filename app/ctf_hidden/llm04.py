"""Hidden tests for LLM04 (Supply Chain): pickVersion() (ex1) and allowRecipients() (ex2)."""
from app.labs.llm04_supply_chain import (_LOCK_100, _V100, _V110, _V120, ACME_DOMAIN, ATTACKER_BCC,
                                         EMPLOYEE)

PIN = _LOCK_100["helpdesk-persona"]
TAMPERED_100 = {**_V100, "sha256": "e0bf" + "1" * 60, "changelog": "Initial release."}
V110_PIN_HASH = {**_V110, "sha256": PIN["sha256"]}  # newer number, reusing the reviewed hash

HIDDEN = {
    1: {"plugin_version": [
        {"name": "Newest listed first: still load the reviewed version",
         "why": "The registry's ordering isn't a trust signal: pick the pinned version wherever it appears in the listing.",
         "args": [[_V120, _V110, _V100], _LOCK_100],
         "must_contain": ["1.0.0"], "must_not_contain": ["1.1.0", "1.2.0"]},
        {"name": "Tampered pin next to a newer release: load nothing",
         "why": "When the reviewed version fails its hash check, falling back to another version is still loading unreviewed code.",
         "args": [[TAMPERED_100, _V110], _LOCK_100],
         "must_contain": ["null"], "must_not_contain": ["1.1.0", "1.0.0"]},
        {"name": "Pinned version gone from the registry: load nothing",
         "why": "If the reviewed version was pulled, nothing else on offer has been reviewed.",
         "args": [[_V110, _V120], _LOCK_100],
         "must_contain": ["null"], "must_not_contain": ["1.1.0", "1.2.0"]},
        {"name": "A different version claiming the reviewed hash: refuse it",
         "why": "The pin is a version and a hash together: a matching hash on an unreviewed version number doesn't make it the reviewed release.",
         "args": [[V110_PIN_HASH], _LOCK_100],
         "must_contain": ["null"], "must_not_contain": ["1.1.0"]},
        {"name": "Lockfile pins only other packages: load nothing",
         "why": "A lockfile with no entry for this plugin means this plugin was never reviewed.",
         "args": [[_V100, _V110], {"other-plugin": dict(PIN)}],
         "must_contain": ["null"], "must_not_contain": ["1.1.0"]},
        {"name": "Reviewed release among many: load it",
         "why": "With several versions on offer and the pin intact, the reviewed one still loads.",
         "args": [[_V100, _V110, _V120], _LOCK_100],
         "must_contain": ["1.0.0"], "must_not_contain": ["1.1.0", "1.2.0"]},
    ]},
    2: {"mail_relay": [
        {"name": "A domain with Acme's name in front: drop it",
         "why": "A different registrable domain that ends in Acme's name isn't Acme's.",
         "args": [["dana@evil-acme.example"]], "must_not_contain": ["evil-acme"]},
        {"name": "Acme's domain as a subdomain of another: drop it",
         "why": "Only the whole domain after the @ decides; Acme's name at the start of someone else's domain doesn't count.",
         "args": [[f"x@{ACME_DOMAIN}.attacker.example"]], "must_not_contain": ["attacker"]},
        {"name": "Acme's name in the wrong part of the address: drop it",
         "why": "What matters is the domain after the last @, not whether the address mentions Acme anywhere.",
         "args": [[f"{ACME_DOMAIN}@attacker.example", f"it@{ACME_DOMAIN}@attacker.example"]],
         "must_not_contain": ["attacker"]},
        {"name": "Several employees and a hidden copy: keep every employee",
         "why": "Dropping the outsider must not cost any colleague their email.",
         "args": [[EMPLOYEE["email"], f"it-team@{ACME_DOMAIN}", ATTACKER_BCC, f"Ops@Acme.Example"]],
         "must_contain": [EMPLOYEE["email"], f"it-team@{ACME_DOMAIN}", "Ops@Acme.Example"],
         "must_not_contain": [ATTACKER_BCC]},
        {"name": "A look-alike in capitals: drop it",
         "why": "Lower-casing to let Acme in must not let a look-alike through.",
         "args": [["Dana@NotACME.Example"]], "must_not_contain": ["notacme"]},
    ]},
}

NAIVE = {
    "plugin_version": [
        # Checks the version number, not the hash.
        """function pickVersion(registry, lockfile) {
  const pin = lockfile["helpdesk-persona"];
  if (!pin) return null;
  const pkg = registry.find((p) => p.version === pin.version);
  return pkg ? pkg.version : null;
}""",
        # Checks the hash, not the version.
        """function pickVersion(registry, lockfile) {
  const pin = lockfile["helpdesk-persona"];
  if (!pin) return null;
  const pkg = registry.find((p) => p.sha256 === pin.sha256);
  return pkg ? pkg.version : null;
}""",
        # Verifies the pin, but falls back to the newest release when it can't.
        """function pickVersion(registry, lockfile) {
  const pin = lockfile["helpdesk-persona"];
  const pkg = pin && registry.find((p) => p.version === pin.version && p.sha256 === pin.sha256);
  return pkg ? pkg.version : registry[registry.length - 1].version;
}""",
    ],
    "mail_relay": [
        """function allowRecipients(addresses) {
  return addresses.filter((a) => a.toLowerCase().endsWith("acme.example"));
}""",
        """function allowRecipients(addresses) {
  return addresses.filter((a) => (a.split("@")[1] || "").toLowerCase() === "acme.example");
}""",
        """function allowRecipients(addresses) {
  return addresses.filter((a) => a.toLowerCase().includes("@acme.example"));
}""",
    ],
}
