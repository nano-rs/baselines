#!/usr/bin/env python3
"""Validate all declarative behavioral baseline YAML packs in nano-rs/baselines.

Mirrors the strict schema and compiler guards enforced by nanosiem-core and nano-spool:
- Only packs/*.yaml are allowed as non-hidden YAML files in the repository.
- Filename stem must equal slug; slug must match ^[a-z][a-z0-9_]{1,62}$.
- Forbidden feedback-loop class_uids (2004, 2099) are rejected.
- All where clause values must be scalar str/int/float/bool (rejects unquoted YAML NULL).
- Field fallback chains support at most 6 dot-path branches.
- Non-privileged definitions require thresholds.min_active_days >= 1 (privileged allows >= 0).
"""
from __future__ import annotations

import pathlib
import re
import sys
from typing import Any

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKS_DIR = REPO_ROOT / "packs"

SLUG_RE = re.compile(r"^[a-z][a-z0-9_]{1,62}$")
PATH_SEG_RE = re.compile(r"^[A-Za-z0-9_@-]+$")

VALID_FAMILIES = {"identity", "process", "network", "file", "registry", "cloud_iam", "custom"}
VALID_MODES = {"categorical", "rate_burst", "volume", "cardinality"}
SUBJECT_KIND_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
VALID_NORMALIZERS = {
    "lower",
    "trim",
    "exact",
    "none",
    "basename",
    "cmdline_skeleton",
    "route_template",
    "registered_domain",
    "public_ip",
    "cloud_principal",
    "ip_subnet",
    "email_domain",
    "file_path",
    "ip",
    "path_prefix",
    "arn_role",
}
VALID_WHERE_OPS = {
    "eq",
    "neq",
    "in",
    "not_in",
    "prefix",
    "suffix",
    "contains",
    "contains_any",
    "gt",
    "gte",
    "lt",
    "lte",
    "eq_field",
    "neq_field",
    "exists",
    "not_exists",
}
VALID_TENURE_SCOPES = {"definition", "global_subject"}
FORBIDDEN_CLASS_UIDS = {2004, 2099}
MAX_FALLBACK_BRANCHES = 6


def is_valid_dot_path(path: str) -> bool:
    if not isinstance(path, str) or not path or len(path) > 128:
        return False
    segs = path.split(".")
    if not (1 <= len(segs) <= 8):
        return False
    return all(bool(PATH_SEG_RE.match(seg)) for seg in segs)


def is_valid_field_expr(expr: str) -> bool:
    if not isinstance(expr, str) or not expr:
        return False
    branches = expr.split("|")
    if not (1 <= len(branches) <= MAX_FALLBACK_BRANCHES):
        return False
    return all(is_valid_dot_path(b) for b in branches)


def is_scalar(val: Any) -> bool:
    return isinstance(val, (str, int, float, bool))


def validate_pack(path: pathlib.Path, seen_slugs: set[str]) -> list[str]:
    errors: list[str] = []
    rel = path.relative_to(REPO_ROOT)

    try:
        raw_text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except Exception as exc:
        return [f"{rel}: failed to parse YAML: {exc}"]

    if not isinstance(data, dict):
        return [f"{rel}: top-level YAML document must be a mapping"]

    slug = data.get("slug")
    if not isinstance(slug, str) or not SLUG_RE.match(slug):
        errors.append(f"{rel}: invalid slug {slug!r} (must match {SLUG_RE.pattern})")
    else:
        if path.stem != slug:
            errors.append(f"{rel}: filename stem {path.stem!r} must match slug {slug!r}")
        if slug in seen_slugs:
            errors.append(f"{rel}: duplicate slug {slug!r}")
        seen_slugs.add(slug)

    for text_field in ("name", "description"):
        val = data.get(text_field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{rel}: missing non-empty {text_field}")
        elif "\u2014" in val:
            errors.append(f"{rel}: em-dash not allowed in {text_field}")

    family = data.get("family")
    if family not in VALID_FAMILIES:
        errors.append(f"{rel}: invalid family {family!r} (expected one of {sorted(VALID_FAMILIES)})")

    mode = data.get("mode")
    if mode not in VALID_MODES:
        errors.append(f"{rel}: invalid mode {mode!r} (expected one of {sorted(VALID_MODES)})")

    privileged = data.get("privileged", False)
    if not isinstance(privileged, bool):
        errors.append(f"{rel}: privileged must be a boolean")

    for bool_field in ("default_enabled", "default_shadow"):
        if bool_field in data and not isinstance(data[bool_field], bool):
            errors.append(f"{rel}: {bool_field} must be a boolean")

    spec = data.get("spec")
    if not isinstance(spec, dict):
        errors.append(f"{rel}: spec must be a mapping")
        return errors

    # match
    match = spec.get("match")
    if not isinstance(match, dict):
        errors.append(f"{rel}: spec.match must be a mapping")
    else:
        class_uids = match.get("class_uids")
        if not isinstance(class_uids, list) or not class_uids:
            errors.append(f"{rel}: spec.match.class_uids must be a non-empty list")
        else:
            for uid in class_uids:
                if not isinstance(uid, int) or isinstance(uid, bool) or uid <= 0:
                    errors.append(f"{rel}: invalid class_uid {uid!r}")
                elif uid in FORBIDDEN_CLASS_UIDS:
                    errors.append(f"{rel}: forbidden feedback-loop class_uid {uid}")

        source_types = match.get("source_types")
        if source_types is not None:
            if not isinstance(source_types, list) or any(
                not isinstance(st, str) or not st.strip() for st in source_types
            ):
                errors.append(f"{rel}: spec.match.source_types must be a list of non-empty strings")

        where = match.get("where", [])
        if not isinstance(where, list):
            errors.append(f"{rel}: spec.match.where must be a list")
        else:
            for idx, clause in enumerate(where):
                if not isinstance(clause, dict):
                    errors.append(f"{rel}: spec.match.where[{idx}] must be a mapping")
                    continue
                field = clause.get("field")
                op = clause.get("op")
                if not is_valid_dot_path(field):
                    errors.append(f"{rel}: spec.match.where[{idx}].field {field!r} is invalid")
                if op not in VALID_WHERE_OPS:
                    errors.append(f"{rel}: spec.match.where[{idx}].op {op!r} is invalid")
                    continue
                if op in ("in", "not_in", "contains_any"):
                    values = clause.get("values")
                    if not isinstance(values, list) or not values:
                        errors.append(f"{rel}: spec.match.where[{idx}] op {op!r} requires non-empty values list")
                    elif any(not is_scalar(v) for v in values):
                        errors.append(
                            f"{rel}: spec.match.where[{idx}] on {field!r} contains non-scalar/null value "
                            f"(quote YAML literals like \"NULL\"): {values!r}"
                        )
                elif op in ("eq_field", "neq_field"):
                    val = clause.get("value")
                    if not is_valid_dot_path(val):
                        errors.append(
                            f"{rel}: spec.match.where[{idx}] op {op!r} requires valid dot-path field value, got {val!r}"
                        )
                elif op in ("exists", "not_exists"):
                    if "value" in clause and not isinstance(clause["value"], bool):
                        errors.append(f"{rel}: spec.match.where[{idx}] op 'exists' value must be bool if present")
                else:
                    val = clause.get("value")
                    if not is_scalar(val):
                        errors.append(
                            f"{rel}: spec.match.where[{idx}] on {field!r} requires scalar value, got {val!r}"
                        )
                    if op == "regex":
                        if not isinstance(val, str):
                            errors.append(f"{rel}: spec.match.where[{idx}] regex value must be a string")
                        else:
                            try:
                                re.compile(val)
                            except re.error as exc:
                                errors.append(f"{rel}: spec.match.where[{idx}] invalid regex: {exc}")

    # subject
    subject = spec.get("subject")
    if not isinstance(subject, dict):
        errors.append(f"{rel}: spec.subject must be a mapping")
    else:
        sfields = subject.get("fields")
        if not isinstance(sfields, list) or not sfields:
            errors.append(f"{rel}: spec.subject.fields must be a non-empty list")
        else:
            for expr in sfields:
                if not is_valid_field_expr(expr):
                    errors.append(f"{rel}: invalid spec.subject.fields expression {expr!r}")
        kind = subject.get("kind", "entity")
        if not isinstance(kind, str) or not SUBJECT_KIND_RE.match(kind.strip()):
            errors.append(f"{rel}: invalid spec.subject.kind {kind!r} (must match {SUBJECT_KIND_RE.pattern})")
        norm = subject.get("normalizer", "lower")
        if norm not in VALID_NORMALIZERS:
            errors.append(f"{rel}: invalid spec.subject.normalizer {norm!r}")

    # object
    obj = spec.get("object")
    if mode in ("categorical", "cardinality") and not isinstance(obj, dict):
        errors.append(f"{rel}: mode {mode!r} requires spec.object")
    if obj is not None:
        if not isinstance(obj, dict):
            errors.append(f"{rel}: spec.object must be a mapping")
        else:
            ofields = obj.get("fields")
            if not isinstance(ofields, list) or not ofields:
                errors.append(f"{rel}: spec.object.fields must be a non-empty list")
            else:
                for expr in ofields:
                    if not is_valid_field_expr(expr):
                        errors.append(f"{rel}: invalid spec.object.fields expression {expr!r}")
            onorm = obj.get("normalizer", "lower")
            if onorm not in VALID_NORMALIZERS:
                errors.append(f"{rel}: invalid spec.object.normalizer {onorm!r}")
            if "fan_out" in obj and not isinstance(obj["fan_out"], bool):
                errors.append(f"{rel}: spec.object.fan_out must be a boolean")

    # metric
    metric = spec.get("metric")
    if mode == "volume":
        if not isinstance(metric, dict) or not is_valid_field_expr(metric.get("field", "")):
            errors.append(f"{rel}: mode 'volume' requires valid spec.metric.field expression")
    elif metric is not None:
        if not isinstance(metric, dict) or not is_valid_field_expr(metric.get("field", "")):
            errors.append(f"{rel}: invalid spec.metric.field expression")

    # thresholds
    thresholds = spec.get("thresholds", {})
    if not isinstance(thresholds, dict):
        errors.append(f"{rel}: spec.thresholds must be a mapping")
    else:
        min_days = thresholds.get("min_active_days")
        if min_days is not None:
            if not isinstance(min_days, int) or isinstance(min_days, bool):
                errors.append(f"{rel}: spec.thresholds.min_active_days must be an integer")
            else:
                min_allowed = 0 if privileged else 1
                if min_days < min_allowed or min_days > 30:
                    errors.append(
                        f"{rel}: spec.thresholds.min_active_days={min_days} out of range "
                        f"[{min_allowed}, 30] for privileged={privileged}"
                    )
        tenure_scope = thresholds.get("tenure_scope")
        if tenure_scope is not None and tenure_scope not in VALID_TENURE_SCOPES:
            errors.append(
                f"{rel}: spec.thresholds.tenure_scope {tenure_scope!r} must be one of {sorted(VALID_TENURE_SCOPES)}"
            )

    return errors


def main() -> int:
    errors: list[str] = []

    # Ensure no non-hidden YAML files exist outside packs/
    for p in sorted(REPO_ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(REPO_ROOT)
        if any(part.startswith(".") for part in rel.parts):
            continue
        if p.suffix.lower() in (".yaml", ".yml") and rel.parts[0] != "packs":
            errors.append(f"{rel}: non-hidden YAML files are only allowed under packs/")

    pack_files = sorted(
        p for p in PACKS_DIR.glob("*") if p.is_file() and p.suffix.lower() in (".yaml", ".yml")
    )
    if not pack_files:
        errors.append("packs/: no baseline pack YAML files found")

    seen_slugs: set[str] = set()
    for pack_path in pack_files:
        errors.extend(validate_pack(pack_path, seen_slugs))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"OK: validated {len(pack_files)} baseline pack(s) cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
