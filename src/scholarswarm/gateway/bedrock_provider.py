"""Amazon Bedrock provider using the model-agnostic Converse API (Claude, Nova, ... one code path)."""

from __future__ import annotations

from .prompts import render_user
from .types import LLMRequest, ProviderError, ProviderResult

_TRANSIENT = {"ThrottlingException", "ModelTimeoutException", "ServiceUnavailableException",
              "InternalServerException", "ModelNotReadyException", "ModelErrorException"}  # fmt: skip


class BedrockProvider:
    name = "bedrock"

    def __init__(self, region: str = "us-east-1", spotlight: bool = True, client=None):
        if client is None:
            import boto3
            from botocore.config import Config

            # retries are owned by the gateway (so they are visible in the ledger), not by botocore
            client = boto3.client("bedrock-runtime", region_name=region,
                                  config=Config(retries={"max_attempts": 1}, read_timeout=300))
        self.client, self.spotlight = client, spotlight

    def complete(self, model_id: str, req: LLMRequest) -> ProviderResult:
        try:
            # No temperature/top_p: current Claude models reject non-default sampling parameters.
            resp = self.client.converse(
                modelId=model_id,
                system=[{"text": req.system}],
                messages=[{"role": "user", "content": [{"text": render_user(req, self.spotlight)}]}],
                inferenceConfig={"maxTokens": req.max_tokens},
            )
        except Exception as exc:  # noqa: BLE001 - classify every SDK failure for the gateway
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__)
            transient = code in _TRANSIENT or "Timeout" in code or "Connect" in code
            raise ProviderError(f"{code}: {exc}", transient=transient) from exc
        stop = resp.get("stopReason", "end_turn")
        text = "".join(b.get("text", "") for b in resp.get("output", {}).get("message", {}).get("content", []))
        usage = resp.get("usage", {})
        if stop in ("guardrail_intervened", "content_filtered", "refusal") and not text:
            text = "{}"  # the agent treats an empty object as "nothing usable from this call"
        return ProviderResult(text, int(usage.get("inputTokens", 0)), int(usage.get("outputTokens", 0)), stop)
