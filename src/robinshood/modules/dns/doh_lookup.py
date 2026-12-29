from __future__ import annotations

import json
import re
from ipaddress import ip_address

from robinshood.core.types import Finding, ModuleOption, ModuleSpec, RunContext

_QUERY_TYPES = ("A", "AAAA", "CAA", "CNAME", "MX", "NS", "SOA", "SRV", "TXT")
_DEFAULT_QUERY_TYPES = ("A", "AAAA", "MX", "NS", "TXT")

MODULE = ModuleSpec(
    name="dns_doh",
    category="dns",
    description="DNS record lookup via Google's public DNS-over-HTTPS resolver.",
    consumes="domain",
    produces=("ip", "mx", "ns", "txt", "domain", "caa", "soa", "srv"),
    passive=True,
    source_url="https://dns.google/resolve",
    options=(
        ModuleOption(
            name="record_types",
            description="Comma-separated DNS record types to request through DNS-over-HTTPS.",
            kind="choice_list",
            default=_DEFAULT_QUERY_TYPES,
            choices=_QUERY_TYPES,
        ),
    ),
)

_A = 1
_AAAA = 28
_TXT = 16
_FINDING_TYPES = {
    _A: "ip",
    2: "ns",
    5: "domain",  # CNAME
    6: "soa",
    15: "mx",
    _TXT: "txt",
    _AAAA: "ip",
    33: "srv",
    257: "caa",
}
_PLAIN_TXT = re.compile(r'"([^"\\]*)"')


def _answer_value(code: int, data: str) -> str:
    if code == _TXT:
        match = _PLAIN_TXT.fullmatch(data)
        return match[1] if match else data
    if code in (_A, _AAAA):
        version = 4 if code == _A else 6
        try:
            address = ip_address(data)
        except ValueError:
            address = None
        if address is None or address.version != version or "%" in data:
            raise ValueError(f"invalid IPv{version} address in DNS Answer")
    return data


def _parse_answers(answers: list[object], target: str, source_url: str) -> list[Finding]:
    observations = []
    for answer in answers:
        if not isinstance(answer, dict):
            raise ValueError("expected a DNS Answer object")
        code = answer.get("type")
        if type(code) is not int or not 1 <= code <= 65535:
            raise ValueError("invalid or missing DNS Answer type")
        data = answer.get("data")
        if not isinstance(data, str) or not data.strip():
            raise ValueError("invalid or missing DNS Answer data")
        owner = answer.get("name", ".")
        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("invalid DNS Answer name")
        ttl = answer.get("TTL", 0)
        if type(ttl) is not int or ttl < 0:
            raise ValueError("invalid DNS Answer TTL")

        finding_type = _FINDING_TYPES.get(code)
        if finding_type is None:
            continue
        finding = Finding(
            type=finding_type,
            value=_answer_value(code, data),
            module=MODULE.name,
            target=target,
            source_url=source_url,
            raw=answer,
        )
        key = (owner.rstrip(".").lower(), code, data, ttl, json.dumps(answer, sort_keys=True))
        observations.append((key, finding))

    if answers and not observations:
        raise ValueError("no supported DNS Answer types")
    observations.sort(key=lambda observation: observation[0])
    return [finding for _, finding in observations]


def run(target: str, ctx: RunContext) -> list[Finding]:
    findings: list[Finding] = []
    record_types = ctx.option("record_types", _DEFAULT_QUERY_TYPES)
    for record_type in record_types:
        if record_type not in _QUERY_TYPES:
            raise ValueError("unsupported DNS query record type")
        resp = ctx.http.get(
            MODULE.source_url,
            params={"name": target, "type": record_type},
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict):
            raise ValueError("expected a DNS response object")
        status = data.get("Status")
        if type(status) is not int:
            raise ValueError("invalid or missing DNS Status")
        truncated = data.get("TC", False)
        if not isinstance(truncated, bool):
            raise ValueError("invalid DNS TC flag")
        if truncated:
            raise ValueError("truncated DNS response")
        if status == 3:  # NXDOMAIN can still include aliases in the answer section.
            continue
        if status != 0:
            raise RuntimeError(f"DNS status {status} for {record_type} query")
        answers = data.get("Answer", [])
        if not isinstance(answers, list):
            raise ValueError("expected a DNS Answer list")
        source_url = f"{MODULE.source_url}?name={target}&type={record_type}"
        findings.extend(_parse_answers(answers, target, source_url))
    return findings
