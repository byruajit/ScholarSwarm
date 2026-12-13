#!/usr/bin/env python
"""Create (or update) the Bedrock guardrail from config/guardrail.json and publish a version.

    python scripts/provision_guardrail.py --region us-east-1

Prints the two environment variables to set. Needs bedrock:CreateGuardrail, UpdateGuardrail,
CreateGuardrailVersion and ListGuardrails. NOT run during the build of this repository (no AWS
credentials were available); the request shape follows the boto3 `create_guardrail` API.
"""

import argparse
import json
from pathlib import Path

import boto3


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--region", default="us-east-1")
    ap.add_argument("--config", default=str(Path(__file__).resolve().parents[1] / "config" / "guardrail.json"))
    a = ap.parse_args()
    spec = json.loads(Path(a.config).read_text(encoding="utf-8"))
    client = boto3.client("bedrock", region_name=a.region)
    existing = None
    for page in client.get_paginator("list_guardrails").paginate():
        existing = next((g for g in page["guardrails"] if g["name"] == spec["name"]), existing)
    if existing:
        gid = existing["id"]
        client.update_guardrail(guardrailIdentifier=gid, **spec)
        print(f"updated guardrail {gid}")
    else:
        gid = client.create_guardrail(**spec)["guardrailId"]
        print(f"created guardrail {gid}")
    version = client.create_guardrail_version(guardrailIdentifier=gid, description="published by provision_guardrail.py")["version"]
    print(f"\nSCHOLARSWARM_GUARDRAIL_ID={gid}\nSCHOLARSWARM_GUARDRAIL_VERSION={version}")


if __name__ == "__main__":
    main()
