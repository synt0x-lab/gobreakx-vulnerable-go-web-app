# Hooks for zap-api-scan.py (--hook), used by tools/bench-dast.sh.
#
# zap_started records the add-ons of the ZAP instance that runs the scan,
# read from its API (autoupdate/view/installedAddons), in
# /zap/wrk/zap-addons.json: id, version and status of each, sorted by id.
# The scan's rules come from these add-ons, so the record says which rule
# versions produced the alerts. It also checks that the replacer rule that
# adds the API token is loaded and enabled. Any error here stops the scan
# (zap-api-scan.py exits with 3), so no measurement runs without its record.
import json

STATUSES = ("release", "beta", "alpha")


def zap_started(zap, target):
    addons = []
    for a in zap.autoupdate.installed_addons:
        entry = {"id": a.get("id", ""), "version": a.get("version", ""), "status": a.get("status", "")}
        if not entry["id"] or not entry["version"] or entry["status"] not in STATUSES:
            raise RuntimeError("zap-hooks: unexpected add-on entry %r" % (a,))
        addons.append(entry)
    if not addons:
        raise RuntimeError("zap-hooks: the ZAP API lists no installed add-ons")
    addons.sort(key=lambda e: e["id"])
    with open("/zap/wrk/zap-addons.json", "w") as f:
        json.dump(addons, f, indent=1)

    auth = [r for r in zap.replacer.rules if r.get("description") == "auth"]
    if len(auth) != 1 or str(auth[0].get("enabled")).lower() != "true" or auth[0].get("matchString") != "Authorization":
        raise RuntimeError("zap-hooks: the replacer rule 'auth' is missing or not enabled")
