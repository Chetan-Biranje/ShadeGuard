"""SBOM generation utilities producing SPDX 2.3 and CycloneDX 1.5 JSON documents."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from shadeguard_adapters.models import DependencyComponent


def generate_spdx_sbom(
    components: list[DependencyComponent],
    project_name: str = "shadeguard-target",
) -> dict[str, Any]:
    """Generate a standards-compliant SPDX 2.3 JSON SBOM."""
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    packages: list[dict[str, Any]] = []
    relationships: list[dict[str, str]] = []

    for idx, comp in enumerate(components, start=1):
        spdx_id = f"SPDXRef-Package-{idx}"
        packages.append(
            {
                "name": comp.name,
                "SPDXID": spdx_id,
                "versionInfo": comp.version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": comp.license_id or "NOASSERTION",
                "licenseDeclared": comp.license_id or "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": comp.purl,
                    }
                ],
            }
        )
        relationships.append(
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": spdx_id,
            }
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": project_name,
        "documentNamespace": f"https://shadeguard.chetanbiranje.dev/spdx/{uuid.uuid4()}",
        "creationInfo": {
            "created": now,
            "creators": ["Tool: ShadeGuard-0.1.0"],
        },
        "packages": packages,
        "relationships": relationships,
    }


def generate_cyclonedx_sbom(
    components: list[DependencyComponent],
    project_name: str = "shadeguard-target",
) -> dict[str, Any]:
    """Generate a standards-compliant CycloneDX 1.5 JSON SBOM."""
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    cdx_components: list[dict[str, Any]] = []
    for comp in components:
        entry: dict[str, Any] = {
            "type": "library",
            "bom-ref": comp.purl,
            "name": comp.name,
            "version": comp.version,
            "purl": comp.purl,
        }
        if comp.license_id:
            entry["licenses"] = [{"license": {"id": comp.license_id}}]
        cdx_components.append(entry)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": [{"vendor": "ShadeX", "name": "ShadeGuard", "version": "0.1.0"}],
            "component": {"type": "application", "name": project_name},
        },
        "components": cdx_components,
    }
