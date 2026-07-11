"""Offline ContextArtifact comparison."""

from __future__ import annotations

from difflib import SequenceMatcher

from .errors import IntegrityError
from .limits import ARTIFACT_MAX_SECTIONS
from .models import ContextArtifact


def diff_artifacts(before: ContextArtifact, after: ContextArtifact) -> dict[str, object]:
    _enforce_diff_limits(before, after)
    before.verify()
    after.verify()
    added, removed, changed = _diff_sections(before, after)
    metadata_fields = {
        "content_id": (before.content_id, after.content_id),
        "capture_id": (before.capture_id, after.capture_id),
        "status_code": (before.response.status_code, after.response.status_code),
        "content_type": (before.response.content_type, after.response.content_type),
        "final_url": (before.provenance.final_url, after.provenance.final_url),
        "extractor": (
            f"{before.provenance.extractor}:{before.provenance.extractor_version}",
            f"{after.provenance.extractor}:{after.provenance.extractor_version}",
        ),
        "policy": (before.provenance.policy, after.provenance.policy),
        "redirect_chain": (
            [hop.to_dict() for hop in before.provenance.redirect_chain],
            [hop.to_dict() for hop in after.provenance.redirect_chain],
        ),
    }
    metadata = {
        key: {"before": values[0], "after": values[1]}
        for key, values in metadata_fields.items()
        if values[0] != values[1]
    }
    return {
        "metadata": metadata,
        "sections": {"added": added, "removed": removed, "changed": changed},
    }


def _diff_sections(
    before: ContextArtifact, after: ContextArtifact
) -> tuple[list[str], list[str], list[str]]:
    old = before.sections
    new = after.sections
    matcher = SequenceMatcher(
        a=[(section.kind, section.sha256) for section in old],
        b=[(section.kind, section.sha256) for section in new],
        # Popular repeated tokens trade exact ambiguous alignment for bounded availability.
        autojunk=True,
    )
    added: list[str] = []
    removed: list[str] = []
    changed: list[str] = []
    for operation, old_start, old_end, new_start, new_end in matcher.get_opcodes():
        if operation == "equal":
            continue
        if operation == "delete":
            removed.extend(section.citation_id for section in old[old_start:old_end])
            continue
        if operation == "insert":
            added.extend(section.citation_id for section in new[new_start:new_end])
            continue
        old_block = old[old_start:old_end]
        new_block = new[new_start:new_end]
        paired = min(len(old_block), len(new_block))
        changed.extend(section.citation_id for section in new_block[:paired])
        removed.extend(section.citation_id for section in old_block[paired:])
        added.extend(section.citation_id for section in new_block[paired:])
    return sorted(added), sorted(removed), sorted(changed)


def _enforce_diff_limits(before: ContextArtifact, after: ContextArtifact) -> None:
    try:
        before_count = len(before.sections)
        after_count = len(after.sections)
    except (AttributeError, TypeError) as exc:
        raise IntegrityError("artifact diff structure is malformed") from exc
    if before_count > ARTIFACT_MAX_SECTIONS or after_count > ARTIFACT_MAX_SECTIONS:
        raise IntegrityError("artifact diff section count exceeds the limit")
