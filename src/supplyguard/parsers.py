from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import Component


class SBOMParseError(ValueError):
    """Raised when an input is not a supported JSON SBOM."""


def load_document(path: Path, max_bytes: int = 10 * 1024 * 1024) -> dict[str, Any]:
    if not path.is_file():
        raise SBOMParseError(f"input is not a regular file: {path}")
    if path.stat().st_size > max_bytes:
        raise SBOMParseError(f"input exceeds the {max_bytes} byte safety limit")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SBOMParseError(f"could not read valid UTF-8 JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise SBOMParseError("top-level JSON value must be an object")
    return document


def detect_format(document: dict[str, Any]) -> str:
    if document.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    if document.get("spdxVersion"):
        return "spdx"
    raise SBOMParseError("unsupported SBOM: expected CycloneDX bomFormat or SPDX spdxVersion")


def parse_components(
    document: dict[str, Any], source: str
) -> tuple[str, list[Component], dict[str, Any], tuple[str, ...]]:
    format_name = detect_format(document)
    if format_name == "cyclonedx":
        version = _text(document.get("specVersion"))
        if version not in {"1.3", "1.4", "1.5", "1.6", "1.7"}:
            raise SBOMParseError(f"unsupported CycloneDX specVersion: {version or '<missing>'}")
        return (
            format_name,
            _cyclonedx_components(document, source),
            _cyclonedx_metadata(document),
            _cyclonedx_references(document),
        )
    version = _text(document.get("spdxVersion"))
    if version not in {"SPDX-2.2", "SPDX-2.3"}:
        raise SBOMParseError(f"unsupported SPDX version: {version or '<missing>'}")
    return (
        format_name,
        _spdx_components(document, source),
        _spdx_metadata(document),
        _spdx_references(document),
    )


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _collect_cyclonedx_components(
    raw_components: list[Any], source: str, result: list[Component], depth: int = 0
) -> None:
    if depth > 32:
        raise SBOMParseError("CycloneDX component nesting exceeds safety limit (32)")
    for raw in raw_components:
        if not isinstance(raw, dict):
            raise SBOMParseError("CycloneDX component entries must be objects")
        ref = _text(raw.get("bom-ref")) or f"component-{len(result) + 1}"
        licenses = raw.get("licenses", [])
        license_ids: list[str] = []
        if isinstance(licenses, list):
            for item in licenses:
                if isinstance(item, dict):
                    expression = _text(item.get("expression"))
                    if expression:
                        license_ids.append(expression)
                        continue
                    license_data = item.get("license")
                    if isinstance(license_data, dict):
                        value = _text(license_data.get("id")) or _text(license_data.get("name"))
                        if value:
                            license_ids.append(value)
        result.append(Component(
            ref=ref,
            name=_text(raw.get("name")),
            version=_text(raw.get("version")),
            purl=_text(raw.get("purl")) or None,
            supplier=_text((raw.get("supplier") or {}).get("name"))
            if isinstance(raw.get("supplier"), dict) else None,
            licenses=tuple(license_ids),
            source=source,
        ))
        nested = raw.get("components")
        if isinstance(nested, list) and nested:
            _collect_cyclonedx_components(nested, source, result, depth + 1)


def _cyclonedx_components(document: dict[str, Any], source: str) -> list[Component]:
    raw_components = document.get("components", [])
    if not isinstance(raw_components, list):
        raise SBOMParseError("CycloneDX components must be an array")
    result: list[Component] = []
    _collect_cyclonedx_components(raw_components, source, result)
    return result


def _spdx_components(document: dict[str, Any], source: str) -> list[Component]:
    raw_packages = document.get("packages", [])
    if not isinstance(raw_packages, list):
        raise SBOMParseError("SPDX packages must be an array")
    result: list[Component] = []
    for index, raw in enumerate(raw_packages):
        if not isinstance(raw, dict):
            raise SBOMParseError("SPDX package entries must be objects")
        ref = _text(raw.get("SPDXID")) or f"package-{index + 1}"
        external_refs = raw.get("externalRefs", [])
        purl: str | None = None
        if isinstance(external_refs, list):
            for item in external_refs:
                if isinstance(item, dict) and item.get("referenceType") == "purl":
                    purl = _text(item.get("referenceLocator")) or None
                    break
        concluded = _text(raw.get("licenseConcluded"))
        declared = _text(raw.get("licenseDeclared"))
        sentinels = {"NONE", "NOASSERTION"}
        license_value = (
            concluded if concluded and concluded.upper() not in sentinels else (
                declared if declared and declared.upper() not in sentinels else ""
            )
        )
        raw_supplier = _text(raw.get("supplier"))
        supplier_value = (
            raw_supplier if raw_supplier and raw_supplier.upper() not in sentinels else None
        )
        result.append(Component(
            ref=ref,
            name=_text(raw.get("name")),
            version=_text(raw.get("versionInfo")),
            purl=purl,
            supplier=supplier_value,
            licenses=(license_value,) if license_value else (),
            source=source,
        ))
    return result


def _cyclonedx_metadata(document: dict[str, Any]) -> dict[str, Any]:
    metadata = document.get("metadata")
    return metadata if isinstance(metadata, dict) else {}


def _collect_ignored_cdx_refs(component: dict[str, Any], ignored: set[str], depth: int = 0) -> None:
    if depth > 32:
        raise SBOMParseError("CycloneDX metadata component nesting exceeds safety limit (32)")
    ref = _text(component.get("bom-ref"))
    if ref:
        ignored.add(ref)
    nested = component.get("components")
    if isinstance(nested, list):
        for child in nested:
            if not isinstance(child, dict):
                raise SBOMParseError("CycloneDX metadata subcomponent entries must be objects")
            _collect_ignored_cdx_refs(child, ignored, depth + 1)


def _cyclonedx_references(document: dict[str, Any]) -> tuple[str, ...]:
    dependencies = document.get("dependencies", [])
    if not isinstance(dependencies, list):
        raise SBOMParseError("CycloneDX dependencies must be an array")
    ignored_refs: set[str] = set()
    metadata = document.get("metadata")
    if isinstance(metadata, dict):
        root_component = metadata.get("component")
        if isinstance(root_component, dict):
            _collect_ignored_cdx_refs(root_component, ignored_refs)
    references: list[str] = []
    seen: set[str] = set()
    for item in dependencies:
        if not isinstance(item, dict):
            raise SBOMParseError("CycloneDX dependency entries must be objects")
        source_ref = _text(item.get("ref"))
        if source_ref and source_ref not in ignored_refs and source_ref not in seen:
            seen.add(source_ref)
            references.append(source_ref)
        depends_on = item.get("dependsOn", [])
        if isinstance(depends_on, list):
            for value in depends_on:
                dep_ref = _text(value)
                if dep_ref and dep_ref not in ignored_refs and dep_ref not in seen:
                    seen.add(dep_ref)
                    references.append(dep_ref)
    return tuple(references)


def _spdx_metadata(document: dict[str, Any]) -> dict[str, Any]:
    keys = ("SPDXID", "name", "documentNamespace", "creationInfo")
    return {key: document[key] for key in keys if key in document}


def _spdx_references(document: dict[str, Any]) -> tuple[str, ...]:
    relationships = document.get("relationships", [])
    if not isinstance(relationships, list):
        raise SBOMParseError("SPDX relationships must be an array")
    ignored_refs = {"SPDXRef-DOCUMENT"}
    sentinels = {"NONE", "NOASSERTION"}
    doc_spdx_id = _text(document.get("SPDXID"))
    if doc_spdx_id:
        ignored_refs.add(doc_spdx_id)
    for section in ("files", "snippets"):
        entries = document.get(section, [])
        if isinstance(entries, list):
            for entry in entries:
                if isinstance(entry, dict):
                    entry_id = _text(entry.get("SPDXID"))
                    if entry_id:
                        ignored_refs.add(entry_id)
    references: list[str] = []
    seen: set[str] = set()
    for item in relationships:
        if not isinstance(item, dict):
            raise SBOMParseError("SPDX relationship entries must be objects")
        for key in ("spdxElementId", "relatedSpdxElement"):
            value = item.get(key)
            if (
                isinstance(value, str)
                and value not in ignored_refs
                and value.strip().upper() not in sentinels
                and value not in seen
            ):
                seen.add(value)
                references.append(value)
    return tuple(references)
