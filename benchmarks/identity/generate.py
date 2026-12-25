"""Create provider-shaped fictional exports. No verdicts or scenario IDs in the inputs."""

import argparse
import json
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from backend.identity.sources import VERSION, digest

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "fixtures/identity"
CONFIG = ROOT / "config/identity.json"
OWNER = "111122223333"
BUCKET = "fictional-report-store"
ROLE = f"arn:aws:iam::{OWNER}:role/Reports"
PROVIDER = f"arn:aws:iam::{OWNER}:saml-provider/Training"
SESSION = f"arn:aws:sts::{OWNER}:assumed-role/Reports/shared"
PRINCIPAL = "AROAEXAMPLE000000001"
KEY = "ASIAIOSFODNN7EXAMPLE"


def uid(name):
    return str(uuid5(NAMESPACE_URL, "urn:synthetic:identity:" + name))


TENANT = uid("tenant")
ISSUER = f"https://sts.windows.net/{TENANT}/"
USERS = {uid("account-1"): "Asha", uid("account-2"): "Ben"}


def time(minute):
    return f"2027-01-04T02:{minute:02d}:00Z"


def trail(ref, minute, service, name, management=True):
    return dict(
        eventVersion="1.11",
        eventID=uid(ref),
        requestID=uid(ref + "request"),
        eventTime=time(minute),
        eventSource=service + ".amazonaws.com",
        eventName=name,
        recipientAccountId=OWNER,
        awsRegion="us-east-1",
        managementEvent=management,
        eventCategory="Management" if management else "Data",
        readOnly=True,
    )


def issuance(ref="T1", subject="S2"):
    return dict(
        trail(ref, 12, "sts", "AssumeRoleWithSAML"),
        userIdentity=dict(type="SAMLUser"),
        requestParameters=dict(roleArn=ROLE, principalArn=PROVIDER),
        responseElements=dict(
            credentials=dict(accessKeyId=KEY, expiration="2027-01-04T03:12:00Z"),
            assumedRoleUser=dict(arn=SESSION, assumedRoleId=PRINCIPAL + ":shared"),
            subjectType="persistent",
            issuer=ISSUER,
            subject=subject,
            audience="https://signin.aws.amazon.com/saml",
        ),
    )


def read(i):
    event = trail("C" + str(i), 13 + i // 6, "s3", "GetObject", False)
    event.update(
        userIdentity=dict(
            type="AssumedRole",
            principalId=PRINCIPAL + ":shared",
            accountId=OWNER,
            accessKeyId=KEY,
            arn=SESSION,
            sessionContext=dict(
                sessionIssuer=dict(type="Role", arn=ROLE, accountId=OWNER, principalId=PRINCIPAL),
                attributes=dict(creationDate=time(12)),
            ),
        ),
        requestParameters=dict(bucketName=BUCKET, key=f"reports/{i:02d}.csv"),
    )
    if i > 24:
        event["errorCode"] = "AccessDenied"
    return event


def historical(ref, minute, **kwargs):
    return dict(
        id=uid(ref),
        recordedAt=time(minute),
        validFrom="2027-01-01T00:00:00Z",
        validTo="2027-02-01T00:00:00Z",
        **kwargs,
    )


def mapping(ref, minute, account, subject="S2"):
    return historical(
        ref,
        minute,
        tenant=TENANT,
        user=uid("account-" + str(account)),
        issuer=ISSUER,
        subject=subject,
        provider=PROVIDER,
    )


def feeds():
    signins = {
        f"E{i}": dict(
            id=uid(f"E{i}"),
            createdDateTime=time(11),
            userId=user,
            appId=uid("app"),
            ipAddress="192.0.2.64",
            correlationId=uid(f"corr{i}"),
            deviceDetail=dict(deviceId=uid(f"device{i}")),
            status=dict(errorCode=0),
        )
        for i, user in enumerate(USERS, 1)
    }
    directory = dict(
        id=uid("D1"),
        activityDateTime=time(10),
        activityDisplayName="Update user",
        result="success",
        initiatedBy=dict(user=dict(id=uid("admin"))),
        targetResources=[dict(id=uid("account-1"), type="User")],
    )
    trust = historical(
        "R1",
        8,
        resource=ROLE,
        policy={
            "Version": "2012-10-17",
            "Statement": [
                dict(
                    Effect="Allow",
                    Principal={"Federated": PROVIDER},
                    Action="sts:AssumeRoleWithSAML",
                    Condition={"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}},
                )
            ],
        },
    )
    bucket = historical(
        "B1",
        8,
        resource=BUCKET,
        policy={
            "Version": "2012-10-17",
            "Statement": [
                dict(
                    Effect="Allow",
                    Principal={"AWS": ROLE},
                    Action="s3:GetObject",
                    Resource=f"arn:aws:s3:::{BUCKET}/reports/*",
                )
            ],
        },
    )
    return {
        "access": (
            "cloud",
            18,
            {
                "G1": trail("G1", 9, "s3", "GetBucketLocation"),
                **{f"C{i}": read(i) for i in range(1, 29)},
            },
        ),
        "signin": ("signins", 12, signins),
        "audit": ("directory", 11, {"D1": directory}),
        "initial": ("mapping", 12, {"M1": mapping("M1", 9, 2)}),
        "permissions": ("bucket", 10, {"B1": bucket}),
        "relationship": ("trust", 10, {"R1": trust}),
        "session": ("cloud", 23, {"T1": issuance()}),
        "revision": ("mapping", 31, {"M2": mapping("M2", 30, 1)}),
        "adjudication": (
            "resolution",
            35,
            {"A1": dict(mapping("A1", 34, 2), confirms=uid("M1"), supersedes=uid("M2"))},
        ),
    }


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def build(inputs):
    files = {}
    pages = []
    for name, (source, minute, entries) in inputs.items():
        envelope = {"cloud": "Records", "directory": "value", "signins": "value"}.get(
            source, "rows"
        )
        raw = encode({envelope: list(entries.values())})
        filename = name + ".json"
        files[filename] = raw
        labels = {
            row["eventID" if source == "cloud" else "id"]: label for label, row in entries.items()
        }
        page = dict(
            source=source, file=filename, received=time(minute), sha256=digest(raw), labels=labels
        )
        if source in ("signins", "directory"):
            page["tenant"] = TENANT
        if name == "access":
            # Independent lab attestations only. A provider's missing error is not a success.
            page["confirmedReads"] = [uid(f"C{i}") for i in range(1, 25)]
        pages.append(page)
    return dict(
        version=VERSION,
        pages=pages,
        scope=dict(
            owner=OWNER,
            role=ROLE,
            provider=PROVIDER,
            issuer=ISSUER,
            tenant=TENANT,
            users=USERS,
            subjects={"S1": "S1", "S2": "S2"},
            credentials={digest(KEY.encode()): "K7"},
            issuer_alias="L",
        ),
    ), files


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    catalog, files = build(feeds())
    paths = {DATA / name: raw for name, raw in files.items()}
    paths[CONFIG] = encode(catalog)
    if not args.check:
        DATA.mkdir(exist_ok=True, parents=True)
        for path, raw in paths.items():
            path.write_bytes(raw)
    if any(path.read_bytes() != raw for path, raw in paths.items()) or set(DATA.iterdir()) != set(
        paths
    ) - {CONFIG}:
        raise SystemExit("Identity inputs differ")
    print("Verified", len(files), "fictional export pages and their trusted catalog")


if __name__ == "__main__":
    main()
