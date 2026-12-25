"""Version two extensions. The public benchmark's event-v1 contract stays frozen."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

Name = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")]
LocalID = Annotated[str, Field(pattern="^[a-f0-9]{16}$")]
Route = Annotated[str, Field(pattern="^/[a-z0-9/_-]{0,63}$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class File(Strict):
    path: Literal["events.jsonl", "cloudtrail.json"]
    adapter: Literal["lab-v2", "cloudtrail-s3-v1"]
    count: int = Field(ge=0, le=1000)
    sha256: str = Field(pattern="^[a-f0-9]{64}$")


class Interval(Strict):
    action: Name | None = None
    available_at: str | None = None
    source: Literal[
        "waf", "gateway", "application", "deployment", "inventory", "cloudtrail", "source_alert"
    ]
    scope: Name
    start: str
    end: str
    status: Literal["covered", "excluded", "unavailable", "unknown"]


class Manifest(Strict):
    schema_version: Literal["bundle-v2"]
    dataset_id: LocalID
    clock: Literal["simulated"]
    files: list[File] = Field(min_length=1, max_length=1)
    coverage: list[Interval] = Field(max_length=20)
    available_at: str | None = None


class Edge(Strict):
    service: Name
    environment: Name
    edge_id: LocalID | None = None
    client_ip: str | None = Field(default=None, pattern=r"^203\.0\.113\.[0-9]{1,3}$")
    route: Route
    rule_actions: list[Literal["COUNT", "BLOCK", "ALLOW", "CAPTCHA", "CHALLENGE"]] = Field(
        max_length=32
    )
    decision: Literal["ALLOW", "BLOCK", "CAPTCHA", "CHALLENGE"] | None = None


class Gateway(Strict):
    service: Name
    environment: Name
    build: Name
    edge_id: LocalID
    interaction_id: LocalID
    supersedes: LocalID


class Span(Strict):
    service: Name
    environment: Name
    account: Name
    region: Name
    role: Name
    build: Name
    interaction_id: LocalID
    route: Route
    attempt: int = Field(ge=1, le=100)
    action: Literal["GetObject"]
    bucket: Name
    key: str = Field(pattern="^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,159}$")
    sdk_request_id: Name | None = None


class Alert(Strict):
    activity_id: LocalID | None = None
    request_id: Name | None = None
    account: Name | None = None
    region: Name | None = None
    environment: Name | None = None
    vendor_alert_id: Name
    severity: Literal["informational", "low", "medium", "high", "critical"]
    resource: Name
    service: Name


class Observation(Strict):
    schema_version: Literal["event-v2"]
    id: LocalID
    event_time: str
    available_at: str


class EdgeObservation(Observation):
    source: Literal["waf"]
    producer: Literal["edge-lab"]
    data: Edge


class GatewayCorrection(Observation):
    source: Literal["gateway"]
    producer: Literal["gateway-lab"]
    data: Gateway


class SpanObservation(Observation):
    source: Literal["application"]
    producer: Literal["app-lab"]
    data: Span


class AlertObservation(Observation):
    source: Literal["source_alert"]
    producer: Literal["runtime-lab", "cloud-alert-lab"]
    data: Alert
