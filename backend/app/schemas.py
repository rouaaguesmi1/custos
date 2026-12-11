from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    timestamp: datetime | None = None
    source: Literal["auth", "endpoint", "firewall", "vpn", "dns", "cloud"]
    category: Literal["authentication", "privilege", "process", "network", "data", "dns"]
    event_type: str = Field(min_length=2, max_length=60, pattern=r"^[a-z0-9_]+$")
    src_ip: str | None = None
    dst_ip: str | None = None
    username: str | None = Field(default=None, max_length=80)
    host: str | None = Field(default=None, max_length=80)
    process: str | None = Field(default=None, max_length=200)
    domain: str | None = Field(default=None, max_length=200)
    file_hash: str | None = Field(default=None, max_length=128)
    bytes_out: int = Field(default=0, ge=0, le=2_000_000_000)
    message: str = Field(default="", max_length=1000)
    simulated: bool = False

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def valid_ip(cls, value):
        if value:
            ip_address(value)
        return value or None

    @field_validator("timestamp")
    @classmethod
    def naive_utc(cls, value):
        if value and value.tzinfo:
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value


class IngestIn(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=500)


class GenerateIn(BaseModel):
    scenario: Literal["benign", "credential_attack", "malware", "exfiltration"] = "benign"
    count: int = Field(default=25, ge=1, le=200)


class InvestigateIn(BaseModel):
    event_id: int | None = Field(default=None, ge=1)
    incident_id: int | None = Field(default=None, ge=1)


class DecisionIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    decision: Literal["approve", "reject"]
    analyst: str = Field(min_length=2, max_length=80)
    note: str = Field(default="", max_length=500)


class FeedbackIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    analyst: str = Field(min_length=2, max_length=80)
    verdict: Literal["true_positive", "false_positive", "inconclusive"]
    comment: str = Field(default="", max_length=1000)
