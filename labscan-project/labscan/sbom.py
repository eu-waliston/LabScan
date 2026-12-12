"""Geração de SBOM no formato CycloneDX 1.5 (JSON)."""
import datetime
import uuid

from . import __version__


def build_cyclonedx(data: dict) -> dict:
    """`data` é o dicionário retornado por ScanResult.to_dict()."""
    components = []
    for c in data.get("components", []):
        components.append({
            "type": "library",
            "bom-ref": c["purl"],
            "name": c["name"],
            "version": c["version"],
            "purl": c["purl"],
            "properties": [
                {"name": "labscan:ecosystem", "value": c["ecosystem"]},
                {"name": "labscan:source", "value": c.get("source", "")},
            ],
        })
    vulns = {}
    for f in data.get("findings", []):
        if f.get("module") != "SCA" or not f.get("vuln_id"):
            continue
        v = vulns.setdefault(f["vuln_id"], {
            "id": f["vuln_id"],
            "source": {"name": "OSV", "url": "https://osv.dev/" + f["vuln_id"]},
            "ratings": [{"severity": f["severity"].lower(),
                         "method": "other", "source": {"name": "OSV"}}],
            "description": f["detail"],
            "recommendation": f["recommendation"],
            "affects": [],
        })
        if f.get("ref") and not any(a["ref"] == f["ref"] for a in v["affects"]):
            v["affects"].append({"ref": f["ref"]})
    target = data.get("target", "")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc)
                         .isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "labscan",
                                      "version": __version__}]},
            "component": {"type": "container" if data.get("kind") == "image" else "application",
                          "name": target or "alvo", "bom-ref": "root"},
        },
        "components": components,
        "vulnerabilities": list(vulns.values()),
    }
