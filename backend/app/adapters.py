"""Observation adapters only. A source record cannot declare its own trust."""

from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Any, Protocol
from uuid import UUID

from pydantic import RootModel, ValidationError

from app.bundle import LABEL, MAX_RECORD, Bundle, Problem, decode, instant, validate_v1
from app.contracts import AlertObservation, EdgeObservation, GatewayCorrection, SpanObservation


class Extension(
    RootModel[EdgeObservation | SpanObservation | AlertObservation | GatewayCorrection]
):
    pass


LAB_VERSION = "lab-v1.1"


@dataclass(frozen=True)
class Projection:
    raw_id: UUID
    parser_version: str
    source: str
    producer: str
    source_id: str
    original_time: str
    available_at: str
    category: str
    action: str
    outcome: str | None
    resource: str | None
    correlation: dict[str, str]
    fields: dict[str, Any]
    warnings: tuple[str, ...]


class Adapter(Protocol):
    @property
    def version(self) -> str: ...
    def identifies(self, record: dict[str, Any]) -> bool: ...
    def validate(self, record: dict[str, Any]) -> None: ...
    def normalize(self, record: dict[str, Any], ref: UUID) -> Projection: ...


def parse(adapter: Adapter, raw: bytes, ref: UUID) -> Projection:
    if len(raw) > MAX_RECORD:
        raise Problem("Reduce record to 64 KiB including terminator")
    record = decode(raw)
    if not adapter.identifies(record):
        raise Problem("Check record format against the configured adapter")
    adapter.validate(record)
    return adapter.normalize(record, ref)


def select_adapter(bundle: Bundle, lab_version: str = LAB_VERSION) -> Adapter:
    if bundle.adapter == "cloudtrail-s3-v1" and bundle.available_at:
        from app.s3 import S3Adapter

        return S3Adapter(bundle.available_at)
    if bundle.adapter in {"lab-v1", "lab-v2"}:
        return LabAdapter(
            lab_version if bundle.adapter == "lab-v1" else "lab-v2.2", bundle.adapter == "lab-v2"
        )
    raise Problem("Unsupported source adapter")


@dataclass(frozen=True)
class LabAdapter:
    version: str = LAB_VERSION
    extensions: bool = False

    def identifies(self, record: dict[str, Any]) -> bool:
        tag = record.get("schema_version")
        return tag == "event-v1" or (self.extensions and tag == "event-v2")

    def validate(self, record: dict[str, Any]) -> None:
        if record["schema_version"] == "event-v1":
            validate_v1(record)
            return
        try:
            Extension.model_validate(record)
            if record["data"].get("client_ip"):
                IPv4Address(record["data"]["client_ip"])
        except (ValidationError, ValueError):
            raise Problem("Check event-v2 fields and approved producer") from None
        if any(isinstance(v, str) and LABEL.search(v) for v in record["data"].values()):
            raise Problem("Remove reserved labels")
        if instant(record["available_at"]) < instant(record["event_time"]):
            raise Problem("Availability precedes event time")

    def normalize(self, record: dict[str, Any], ref: UUID) -> Projection:
        data = dict(record["data"])
        source = record["source"]
        ids = {
            k: data[k]
            for k in ("edge_id", "interaction_id", "sdk_request_id", "request_id")
            if data.get(k)
        }
        warnings: list[str] = []
        resource = data.get("resource", data.get("route"))
        if "bucket" in data:
            resource = data["bucket"] + "/" + data["key"]
        action = data.get("action", source)
        outcome = data.get("outcome")
        source_id = record["id"]
        if source == "waf":
            if "rule_action" in data:
                data["rule_actions"] = [data["rule_action"]]
            outcome = data.get("decision")
            if not outcome:
                warnings.append("missing_final_disposition")
            if "edge_id" not in ids:
                warnings.append("missing_edge_id")
            if not data.get("client_ip"):
                warnings.append("missing_observed_address")
        elif source == "application":
            for field in ("route", "attempt", "sdk_request_id"):
                if not data.get(field):
                    warnings.append("missing_" + field)
        elif source == "inventory":
            warnings.append("component_version_unavailable")
        elif source == "source_alert":
            source_id = data["vendor_alert_id"]
        return Projection(
            ref,
            self.version,
            source,
            record["producer"],
            source_id,
            record["event_time"],
            record["available_at"],
            {"cloudtrail": "cloud", "waf": "web", "source_alert": "alert"}.get(source, source),
            action,
            outcome,
            resource,
            ids,
            data,
            tuple(warnings),
        )
