import json
from pathlib import Path

from supplyguard.audit import Policy, audit
from supplyguard.parsers import load_document, parse_components

FIXTURES = Path(__file__).parent / "fixtures"


def result_for(name: str, policy: Policy | None = None):
    document = load_document(FIXTURES / name)
    format_name, components, metadata, references = parse_components(document, name)
    return audit(format_name, components, metadata, policy or Policy(), references)


def test_valid_cyclonedx_passes():
    result = result_for("valid-cyclonedx.json")
    assert result.passed
    assert result.counts["components"] == 2


def test_missing_purl_is_error():
    result = result_for("missing-purl.json")
    assert not result.passed
    assert any(item.rule_id == "SG005" for item in result.findings)


def test_duplicate_refs_are_error():
    result = result_for("duplicate-ref.json")
    assert any(item.rule_id == "SG002" for item in result.findings)


def test_spdx_package_url_is_supported():
    result = result_for("valid-spdx.json")
    assert result.passed
    assert result.format == "spdx"


def test_json_output_is_serializable():
    result = result_for("valid-cyclonedx.json")
    json.dumps(result.as_dict())


def test_unknown_dependency_reference_is_error():
    result = result_for("unknown-reference.json")
    assert any(item.rule_id == "SG011" for item in result.findings)


def test_require_supplier_and_license_fail_policy():
    from supplyguard.models import Component

    components = [
        Component(
            ref="pkg-1",
            name="demo",
            version="1.0.0",
            purl="pkg:pypi/demo@1.0.0",
            supplier=None,
            licenses=(),
            source="test",
        )
    ]
    result = audit(
        "cyclonedx",
        components,
        {"tool": "test"},
        Policy(require_purl=True, require_supplier=True, require_license=True),
    )
    assert not result.passed
    assert any(item.rule_id == "SG007" and item.severity == "error" for item in result.findings)
    assert any(item.rule_id == "SG008" and item.severity == "error" for item in result.findings)


def test_spdx_document_root_and_sentinels_do_not_trigger_sg011():
    document = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "demo",
        "documentNamespace": "https://example.invalid/demo",
        "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: test"]},
        "packages": [
            {
                "SPDXID": "SPDXRef-Package-app",
                "name": "app",
                "versionInfo": "1.0.0",
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "MIT",
                "externalRefs": [
                    {"referenceType": "purl", "referenceLocator": "pkg:pypi/app@1.0.0"}
                ],
            }
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": "SPDXRef-Package-app",
            },
            {
                "spdxElementId": "SPDXRef-Package-app",
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": "NONE",
            },
        ],
    }
    fmt, components, metadata, refs = parse_components(document, "inline.spdx.json")
    result = audit(fmt, components, metadata, Policy(require_purl=True, require_license=True), refs)
    assert result.passed
    assert components[0].licenses == ("MIT",)


def test_cyclonedx_expression_license_is_recognized():
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"bom-ref": "app-root", "name": "app"}},
        "components": [
            {
                "bom-ref": "pkg-1",
                "name": "lib",
                "version": "1.0.0",
                "purl": "pkg:pypi/lib@1.0.0",
                "licenses": [{"expression": "MIT OR Apache-2.0"}],
            }
        ],
        "dependencies": [{"ref": "app-root", "dependsOn": ["pkg-1"]}],
    }
    fmt, components, metadata, refs = parse_components(document, "inline.cdx.json")
    result = audit(fmt, components, metadata, Policy(require_purl=True, require_license=True), refs)
    assert result.passed
    assert components[0].licenses == ("MIT OR Apache-2.0",)


def test_spdx_noassertion_supplier_fails_sg007_and_files_spdxid_passes_sg011():
    document = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "demo",
        "documentNamespace": "https://example.invalid/demo",
        "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: test"]},
        "files": [{"SPDXID": "SPDXRef-File-main", "fileName": "main.py"}],
        "packages": [
            {
                "SPDXID": "SPDXRef-Package-app",
                "name": "app",
                "versionInfo": "1.0.0",
                "supplier": "NOASSERTION",
                "licenseDeclared": "MIT",
                "externalRefs": [
                    {"referenceType": "purl", "referenceLocator": "pkg:pypi/app@1.0.0"}
                ],
            }
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-Package-app",
                "relationshipType": "CONTAINS",
                "relatedSpdxElement": "SPDXRef-File-main",
            }
        ],
    }
    fmt, components, metadata, refs = parse_components(document, "inline2.spdx.json")
    policy = Policy(require_purl=True, require_supplier=True)
    result = audit(fmt, components, metadata, policy, refs)
    assert not result.passed
    assert any(item.rule_id == "SG007" and item.severity == "error" for item in result.findings)
    assert not any(item.rule_id == "SG011" for item in result.findings)


def test_purl_namespace_delimiters_and_cyclonedx_ref_dedup_and_non_dict_fail():
    import pytest

    from supplyguard.parsers import SBOMParseError

    bad_purl_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {
                "bom-ref": "pkg-1",
                "name": "pkg",
                "version": "1.0.0",
                "purl": "pkg:pypi/bad?ns/pkg@1.0.0",
            }
        ],
        "dependencies": [
            {"ref": " pkg-1 ", "dependsOn": [" missing ", "missing"]},
        ],
    }
    fmt, components, metadata, refs = parse_components(bad_purl_doc, "inline3.cdx.json")
    assert refs == ("pkg-1", "missing")
    result = audit(fmt, components, metadata, Policy(require_purl=True), refs)
    assert any(item.rule_id == "SG006" for item in result.findings)
    assert sum(1 for item in result.findings if item.rule_id == "SG011") == 1

    with pytest.raises(SBOMParseError):
        parse_components(
            {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": ["not-an-object"]},
            "bad.cdx.json",
        )
