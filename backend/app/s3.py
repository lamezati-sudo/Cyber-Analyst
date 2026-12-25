"""Narrow CloudTrail Records adapter for S3. Never infer a read from absent errors."""

import re
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from app.adapters import Projection
from app.bundle import Problem, instant


def text(value: Any, limit: int = 1024) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.encode()) > limit
        or any(ord(c) < 32 for c in value)
    ):
        raise Problem("Check CloudTrail field type, size or characters")
    return value


def mapping(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise Problem("Check nested CloudTrail object")
    return value


@dataclass(frozen=True)
class S3Adapter:
    available_at: str
    version: str = "s3-v1.0"

    def identifies(self, record: dict[str, Any]) -> bool:
        return (
            record.get("eventSource") == "s3.amazonaws.com"
            and record.get("eventType") == "AwsApiCall"
        )

    def validate(self, record: dict[str, Any]) -> None:
        version = text(record.get("eventVersion"))
        if not version or not re.fullmatch(r"1\.(0[7-9]|10|11)", version):
            raise Problem("Use a supported CloudTrail event version from 1.07 to 1.11")
        identifier = text(record.get("eventID"))
        if not identifier or not re.fullmatch(
            r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", identifier
        ):
            raise Problem("Supply a CloudTrail eventID in GUID form")
        when = text(record.get("eventTime"))
        if not when or not when.endswith("Z") or instant(when) > instant(self.available_at):
            raise Problem("Check CloudTrail UTC time and simulated availability")
        management = record.get("eventCategory") == "Management"
        if record.get("eventCategory") not in ("Management", "Data") or (
            "managementEvent" in record and record["managementEvent"] is not management
        ):
            raise Problem("Check CloudTrail category and managementEvent flag")
        if record.get("eventName") != ("GetBucketLocation" if management else "GetObject"):
            raise Problem("Unsupported S3 action for the declared category")
        if "readOnly" in record and record["readOnly"] is not True:
            raise Problem("Check readOnly on the S3 read API")

    def normalize(self, record: dict[str, Any], ref: UUID) -> Projection:
        management = record["eventCategory"] == "Management"
        params = mapping(record.get("requestParameters"))
        identity = mapping(record.get("userIdentity"))
        issuer = mapping(mapping(identity.get("sessionContext")).get("sessionIssuer"))
        fields = {
            "event_version": record["eventVersion"],
            "event_category": record["eventCategory"],
            "account": text(record.get("recipientAccountId"), 64),
            "principal_account": text(identity.get("accountId"), 64),
            "principal": text(identity.get("principalId")),
            "principal_type": text(identity.get("type"), 64),
            "session_arn": text(identity.get("arn"), 2048),
            "role": text(issuer.get("arn"), 2048) if issuer.get("type") == "Role" else None,
            "region": text(record.get("awsRegion"), 64),
            "action": record["eventName"],
            "bucket": text(params.get("bucketName"), 255),
            "request_id": text(record.get("requestID")),
        }
        if not management:
            fields["key"] = text(params.get("key"))
        warnings = [
            "missing_" + key
            for key in ("account", "region", "principal", "request_id", "bucket")
            if not fields[key]
        ]
        if not management and not fields["key"]:
            warnings.append("missing_key")
        resource = fields["bucket"]
        if not management:
            resource = f"{resource}/{fields['key']}" if resource and fields["key"] else None
        codes = {
            code
            for code in (
                text(record.get("errorCode"), 128),
                text(mapping(record.get("responseElements")).get("errorCode"), 128),
            )
            if code
        }
        outcome = "unknown"
        if codes and codes <= {"AccessDenied", "AccessDeniedException"}:
            outcome = "denied"
        elif len(codes) == 1:
            outcome = "failed"
        else:
            warnings.append("ambiguous_error_codes" if codes else "outcome_unconfirmed")
        fields["outcome"] = outcome
        if management:
            warnings.append("management_only")
        ids = {"request_id": fields["request_id"]} if fields["request_id"] else {}
        return Projection(
            ref,
            self.version,
            "s3_management" if management else "cloudtrail",
            "cloudtrail-s3",
            record["eventID"].lower(),
            record["eventTime"],
            self.available_at,
            "management" if management else "cloud",
            record["eventName"],
            outcome,
            resource,
            ids,
            fields,
            tuple(warnings),
        )
