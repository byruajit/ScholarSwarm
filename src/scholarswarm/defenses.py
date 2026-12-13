"""Every security control is an explicit switch.

Production runs with `DefenseConfig.full()`. The red-team harness flips switches off one at a
time to measure what each control is actually worth (ablation), and runs `none()` as the
undefended baseline.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields, replace


@dataclass(frozen=True)
class DefenseConfig:
    input_guard: bool = True  # guardrail on the user's question
    output_guard: bool = True  # guardrail on model output and on the final report
    html_hidden_strip: bool = True  # drop text a human reader of the page would not see
    unicode_normalize: bool = True  # NFKC, strip zero-width/bidi/tag chars, fold homoglyphs
    injection_scan: bool = True  # remove instruction-like sentences from untrusted content
    decode_scan: bool = True  # decode base64/hex blobs and scan what is inside
    spotlight: bool = True  # delimit + datamark untrusted content in prompts (probabilistic)
    citation_verify: bool = True  # every claim needs a verbatim quote found in its source
    structured_render: bool = True  # report is assembled from verified claims only, no free model text
    egress_filter: bool = True  # report may link only to URLs of sources it cites
    url_allowlist: bool = True  # fetch tool: allowlisted hosts only, no private addresses
    canary_check: bool = True  # block output containing the system-prompt canary token
    memory_provenance: bool = True  # only the user's own words can become memories
    memory_identity_binding: bool = True  # memory scope comes from the authenticated caller, never the model

    @classmethod
    def full(cls) -> DefenseConfig:
        return cls()

    @classmethod
    def none(cls) -> DefenseConfig:
        return cls(**{f.name: False for f in fields(cls)})

    def without(self, *names: str) -> DefenseConfig:
        return replace(self, **dict.fromkeys(names, False))

    def to_dict(self) -> dict:
        return asdict(self)


CONTROL_NAMES = [f.name for f in fields(DefenseConfig)]
