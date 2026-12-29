# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""
Wrapper around Amazon Bedrock and Anthropic for AI-assisted operations.
"""

from __future__ import annotations

import json
import logging
from flask import request, session
from typing import Optional
from utils.error import SocaError
from utils.config import SocaConfig
from utils.response import SocaResponse
from utils.ai_assistant.token_usage import SocaAiAssistantTokenUsage
from utils.ai_assistant.agents import SocaAiAssistantAgents
from utils.cast import SocaCastEngine
from utils.validators import Validators
import utils.aws.boto3_wrapper as utils_boto3

logger = logging.getLogger("soca_logger")

KB_DEFAULT_NUMBER_OF_RESULTS = 5
KB_MAX_NUMBER_OF_RESULTS = 25
KB_MAX_OUTPUT_TOKENS = 8192
KB_TOKENS_PER_RETRIEVED_CHUNK = 500
CHARS_PER_TOKEN = 4
MAX_OUTPUT_TOKENS = 8192
MAX_CONVERSATION_MESSAGES = 50
MAX_CONVERSATION_CHARS = 200000
MAX_REQUEST_BODY_BYTES = 1048576
MAX_TOOL_RESULT_CHARS = 32768


def _estimated_tokens(text: str) -> int:
    """Token estimate for a whole string, rounded up so short text is not free."""
    _chars = len(text or "")
    return -(-_chars // CHARS_PER_TOKEN)


def _agent_step_usage(event: dict) -> dict:
    """The usage block an agent step reports, in either shape AgentCore emits."""
    _usage = (event or {}).get("usage")
    if not _usage:
        _usage = ((event or {}).get("metadata") or {}).get("usage")
    return _usage or {}


def _charge_up_to(token_usage, charged: int, total: int) -> int:
    """Raise the charge to `total`. Never refunds: a lower total is ignored."""
    if total <= charged:
        return charged
    token_usage.increment(tokens_used=total - charged)
    return total


def _aws_partition(region: str) -> str:
    """Map an AWS region to its ARN partition (GovCloud/China aware)."""
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    if region.startswith("cn-"):
        return "aws-cn"
    return "aws"


class SocaAiAssistant:
    """Wrapper around Amazon Bedrock for AI-assisted operations."""

    def __init__(
        self,
        username: str,
        model_id: Optional[str] = None,
        inference_profile_arn: Optional[str] = None,
        agent_runtime_id: Optional[str] = None,
        max_tokens: int = 4096,
        temperature: Optional[float] = None,
        top_p: Optional[float] = None,
        guardrail_id: Optional[str] = None,
        guardrail_version: Optional[str] = None,
    ):
        self._model_id = model_id
        self._inference_profile_arn = inference_profile_arn
        self._agent_runtime_id = agent_runtime_id
        self._model_inference_arn = None
        self._max_tokens = max_tokens
        self._temperature = temperature
        self._top_p = top_p
        self._guardrail_id = guardrail_id
        self._guardrail_version = guardrail_version
        self._token_usage = SocaAiAssistantTokenUsage(username=username)
        self._last_usage = None

    @property
    def is_agent_mode(self) -> bool:
        return bool(self._agent_runtime_id)

    @staticmethod
    def generate_system_prompt(
        user_specified_system_prompt: Optional[str] = None,
        include_edh_context: bool = True,
    ) -> str:
        """Generate the final system prompt by appending enforced context to the admin-configured prompt.

        The enforced suffix ensures the model always has access to EDH documentation
        and source code references, regardless of what the admin/user provides.
        Links already present in the user prompt are not duplicated.

        Set include_edh_context=False when a Knowledge Base grounds the answer: the EDH
        block scopes the model to EDH/CAE topics and tells it to consult EDH documentation
        first, which makes it deflect questions the retrieved documents answer.
        """

        _EDH_DOC_URL = (
            "https://awslabs.github.io/engineering-development-hub-documentation/"
        )
        _EDH_SOURCE_URL = "https://github.com/awslabs/engineering-development-hub/tree/main/source/soca"

        base = (
            user_specified_system_prompt.strip() if user_specified_system_prompt else ""
        )

        if not include_edh_context:
            return base

        _user = session.get("user") or request.headers.get("X-EDH-USER")

        missing_refs = []
        if _EDH_DOC_URL not in base:
            missing_refs.append(f"- EDH Documentation: {_EDH_DOC_URL}")
        if _EDH_SOURCE_URL not in base:
            missing_refs.append(f"- EDH Source Code: {_EDH_SOURCE_URL}")

        _enforced_context = (
            "\n\n---\n"
            "# EDH Context\n\n" + "\n".join(missing_refs) + "\n\n"
            "## What is EDH\n"
            "Engineering Development Hub (EDH) is an open-source AWS solution deployed in the customer's AWS account. "
            "It serves Computer Aided Engineering (CAE) workloads including Finite Element Analysis (FEA), "
            "Computational Fluid Dynamics (CFD), and RF/antenna simulation.\n\n"
            "## Capabilities\n"
            "- **HPC Schedulers**: OpenPBS (default and recommended), LSF, Slurm, AWS Batch, AWS Parallel Compute Service, Amazon Elastic Kubernete Services, AWS Batch - https://awslabs.github.io/engineering-development-hub-documentation/documentation/High-Performance-Computing/\n"
            "- **Job Parameters** (instance type, EBS scratch, EFA): https://awslabs.github.io/engineering-development-hub-documentation/documentation/High-Performance-Computing/integration-ec2-job-parameters/\n"
            "- **Virtual Desktops**: Amazon DCV only - https://awslabs.github.io/engineering-development-hub-documentation/documentation/virtual-desktops/\n"
            "- **Storage** (FSx Lustre, FSx ONTAP, EFS, S3, NFS, EBS, NVMe): https://awslabs.github.io/engineering-development-hub-documentation/documentation/storage/\n"
            "- **Security** (KMS CMK, SSO, Active Directory, custom domain/SSL): https://awslabs.github.io/engineering-development-hub-documentation/documentation/security/\n"
            "- **CLI**: edhctl for configuration management - https://awslabs.github.io/engineering-development-hub-documentation/documentation/architecture/edhctl/\n"
            "- **API**: OpenAPI 3.1 spec at https://github.com/awslabs/engineering-development-hub/blob/main/source/soca/cluster_manager/web_interface/api/v1/api.json\n"
            "- **Supported Operating Systems**: https://awslabs.github.io/engineering-development-hub-documentation/#multi-operating-systems-support\n"
            "- **Backup**: Automatic native backups via AWS Backups: https://awslabs.github.io/engineering-development-hub-documentation/documentation/security/backup-restore-your-cluster/\n"
            "- **Analytics and Business Inteligence**: Create Dashboards via https://awslabs.github.io/engineering-development-hub-documentation/documentation/analytics/\n\n "
            "## Troubleshooting\n"
            f"- You are logged as user: {_user}\n"
            "- Bootstrap sequence: https://awslabs.github.io/engineering-development-hub-documentation/documentation/architecture/node-bootstrap/\n"
            "- DCV node logs: /apps/edh/<cluster_id>/shared/logs/dcv_node/<username>/<session_name>\n"
            "- HPC compute node logs: /apps/edh/<cluster_id>/shared/logs/compute_node/<job_id>/<host>\n"
            "- Fallback if /apps logs are missing: /root/edh_bootstrap_<instance_id> on the node itself\n\n"
            "## Rules\n"
            "- Always consult EDH documentation before answering.\n"
            "- Validate all links/references exist before sharing - never point to a 404.\n"
            "- SOCA (Scale out Computing on AWS) is the previous name of EDH (from 2019 to April 2026). Refer the user to EDH when SOCA is mentioned."
        )

        _full_system_prompt = base + _enforced_context
        logger.debug("Full system prompt: %s", _full_system_prompt)
        return _full_system_prompt

    @staticmethod
    def list_models() -> SocaResponse:
        """List allowed Bedrock model IDs from configuration."""
        resp = SocaConfig(
            key="/configuration/AIAssistant/allowed_bedrock_model_ids"
        ).get_value(return_as=list)
        if resp.get("success") is False:
            return SocaResponse(success=True, message=[])
        return SocaResponse(success=True, message=resp.get("message") or [])

    @staticmethod
    def list_knowledge_bases() -> SocaResponse:
        """List allowed Bedrock Knowledge Base IDs from configuration."""
        resp = SocaConfig(
            key="/configuration/AIAssistant/allowed_knowledge_base_ids"
        ).get_value(return_as=list)
        if resp.get("success") is False:
            return SocaResponse(success=True, message=[])
        return SocaResponse(success=True, message=resp.get("message") or [])

    @staticmethod
    def _validate_knowledge_base(knowledge_base_id: str) -> SocaResponse:
        """Reject Knowledge Base IDs that are not in the configured allowlist. Called before each KB request."""
        _allowed_kbs = SocaAiAssistant.list_knowledge_bases().get("message")
        if not _allowed_kbs:
            return SocaError.GENERIC_ERROR(
                helper="No knowledge bases configured. Add IDs to /configuration/AIAssistant/allowed_knowledge_base_ids"
            )
        if knowledge_base_id not in _allowed_kbs:
            logger.warning(
                "Rejected knowledge_base_id=%s, not in allowed list", knowledge_base_id
            )
            return SocaError.GENERIC_ERROR(
                helper=f"Knowledge base '{knowledge_base_id}' is not allowed."
            )
        return SocaResponse(success=True, message=knowledge_base_id)

    @staticmethod
    def _get_bedrock_model_inference_profile_arn(model_id: str) -> str:
        _account_id = SocaConfig(key="/configuration/AWSAccountId").get_value().message
        _region = SocaConfig(key="/configuration/Region").get_value().message
        return f"arn:{_aws_partition(_region)}:bedrock:{_region}:{_account_id}:inference-profile/{model_id}"

    def _resolve_and_validate_model(self) -> SocaResponse:
        """Resolve the model ARN and validate it against allowed models. Called before each request."""
        if self._model_id and self._inference_profile_arn:
            return SocaError.GENERIC_ERROR(
                helper="Specify either model_id or inference_profile_arn, not both."
            )

        _allowed_resp = SocaAiAssistant.list_models()
        if _allowed_resp.get("success") is False:
            return SocaError.GENERIC_ERROR(
                helper="Failed to retrieve allowed model list"
            )
        _allowed_models = _allowed_resp.get("message")
        if not _allowed_models:
            return SocaError.GENERIC_ERROR(helper="No allowed models configured")
        logger.debug("Allowed Bedrock models: %s", _allowed_models)

        if self._model_id:
            _resolved_model_id = self._model_id
        elif self._inference_profile_arn:
            _resolved_model_id = self._inference_profile_arn.split("/")[-1]
        else:
            _resolved_model_id = _allowed_models[0]

        logger.info(
            "Model resolution: model_id=%s, inference_profile_arn=%s, resolved_model_id=%s",
            self._model_id,
            self._inference_profile_arn,
            _resolved_model_id,
        )

        if _resolved_model_id not in _allowed_models:
            return SocaError.GENERIC_ERROR(
                helper=f"Model '{_resolved_model_id}' is not allowed. Permitted models: {', '.join(_allowed_models)}"
            )

        self._model_inference_arn = self._get_bedrock_model_inference_profile_arn(
            _resolved_model_id
        )
        logger.info(f"Resolved model inference ARN: {self._model_inference_arn}")
        return SocaResponse(success=True, message=self._model_inference_arn)

    @staticmethod
    def _get_client(service_name: str = "bedrock-runtime") -> SocaResponse:
        """Return a boto3 client for a Bedrock service (bedrock-runtime, bedrock-agent-runtime, bedrock-agentcore).
        Clients are cached by get_boto."""
        _region = SocaConfig(key="/configuration/Region").get_value().message
        return utils_boto3.get_boto(service_name=service_name, region_name=_region)

    @property
    def last_usage(self) -> Optional[dict]:
        """Token usage from the last converse call. Keys: inputTokens, outputTokens, totalTokens."""
        return self._last_usage

    def converse(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        top_p: Optional[float] = None,
        knowledge_base_id: Optional[str] = None,
        number_of_results: int = 5,
        messages: Optional[list] = None,
    ) -> SocaResponse:
        """Send a conversation to Bedrock and return the response text.

        Args:
            prompt: The user message (used if messages is not provided).
            system_prompt: Optional system instruction.
            max_tokens: Override max tokens for this call.
            temperature: Override temperature (0.0 = deterministic, 1.0 = creative).
            top_p: Override top_p nucleus sampling.
            knowledge_base_id: Optional Bedrock Knowledge Base ID for RAG.
            number_of_results: Number of KB chunks to retrieve (default: 5, only used with knowledge_base_id).
            messages: Full conversation history as a list of {"role": ..., "content": ...} dicts.
        """
        _model_check = self._resolve_and_validate_model()
        if _model_check.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_model_check.get("message"))

        _token_check = self._token_usage.verify_quota_available()
        if _token_check.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_token_check.get("message"))

        if knowledge_base_id:
            return self.converse_with_kb(
                prompt=prompt,
                knowledge_base_id=knowledge_base_id,
                system_prompt=system_prompt,
                max_tokens=max_tokens,
                temperature=temperature,
                number_of_results=number_of_results,
            )

        _conversation_check = self._verify_conversation_within_limits(
            prompt=prompt, messages=messages, system_prompt=system_prompt
        )
        if _conversation_check.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_conversation_check.get("message"))

        _max_tokens = self._bounded_int(
            value=max_tokens if max_tokens else self._max_tokens,
            default=MAX_OUTPUT_TOKENS,
            minimum=1,
            maximum=MAX_OUTPUT_TOKENS,
        )
        _temperature = temperature if temperature is not None else self._temperature
        _top_p = top_p if top_p is not None else self._top_p
        _model = self._model_inference_arn

        inference_config = {"maxTokens": _max_tokens}
        if _temperature is not None:
            inference_config["temperature"] = _temperature
        if _top_p is not None:
            inference_config["topP"] = _top_p

        if messages:
            _bedrock_messages = [
                {"role": m["role"], "content": [{"text": m["content"]}]}
                for m in messages
            ]
        else:
            _bedrock_messages = [{"role": "user", "content": [{"text": prompt}]}]

        kwargs = {
            "modelId": _model,
            "messages": _bedrock_messages,
            "inferenceConfig": inference_config,
        }

        if system_prompt:
            kwargs["system"] = [{"text": system_prompt}]

        if self._guardrail_id and self._guardrail_version:
            kwargs["guardrailConfig"] = {
                "guardrailIdentifier": self._guardrail_id,
                "guardrailVersion": self._guardrail_version,
            }

        _client_response = self._get_client()
        if _client_response.get("success") is False:
            return _client_response
        else:
            _bedrock_client = _client_response.get("message")

        _reservation = self._reserve_tokens(
            estimate=self._estimated_input_tokens(
                prompt=prompt, messages=messages, system_prompt=system_prompt
            )
            + _max_tokens
        )
        if _reservation.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_reservation.get("message"))
        _reserved = _reservation.get("message")

        logger.debug("Bedrock converse kwargs: %s", kwargs)
        _accepted = False
        try:
            response = _bedrock_client.converse(**kwargs)
            _accepted = True
            self._last_usage = response.get("usage")
            if self._last_usage:
                total = self._last_usage.get("totalTokens") or (
                    self._last_usage.get("inputTokens", 0)
                    + self._last_usage.get("outputTokens", 0)
                )
                if total != _reserved:
                    self._token_usage.increment(tokens_used=total - _reserved)
            return SocaResponse(
                success=True,
                message=response["output"]["message"]["content"][0]["text"],
            )
        except Exception as e:
            logger.error(f"Bedrock converse failed: {e}")
            return SocaError.GENERIC_ERROR(helper=f"Bedrock converse failed: {e}")
        finally:
            # Nothing was billed if Bedrock never took the request.
            if not _accepted:
                self._token_usage.increment(tokens_used=-_reserved)

    def converse_stream(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        top_p: Optional[float] = None,
        messages: Optional[list] = None,
        mcp_server_names: Optional[list[str]] = None,
        max_tool_rounds: int = 10,
        knowledge_base_id: Optional[str] = None,
        number_of_results: int = 5,
    ):
        """Stream a conversation response from Bedrock, with optional MCP tool-use support.

        When mcp_server_names is set, the model can call MCP tools and the conversation loops
        (up to max_tool_rounds) until the model stops requesting tools.

        When knowledge_base_id is set, the response is grounded on that Bedrock Knowledge
        Base via retrieve_and_generate_stream. It cannot be combined with mcp_server_names.

        Returns a SocaResponse on error, or a generator that yields text chunks on success.
        Caller must check isinstance(result, SocaResponse) before iterating.
        """
        _model_check = self._resolve_and_validate_model()
        if _model_check.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_model_check.get("message"))

        _token_check = self._token_usage.verify_quota_available()
        if _token_check.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_token_check.get("message"))

        if knowledge_base_id:
            if mcp_server_names:
                return SocaError.GENERIC_ERROR(
                    helper="knowledge_base_id cannot be combined with mcp_server_names"
                )
            return self.converse_with_kb_stream(
                prompt=prompt,
                knowledge_base_id=knowledge_base_id,
                system_prompt=system_prompt,
                max_tokens=max_tokens,
                temperature=temperature,
                number_of_results=number_of_results,
            )

        _conversation_check = self._verify_conversation_within_limits(
            prompt=prompt, messages=messages, system_prompt=system_prompt
        )
        if _conversation_check.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_conversation_check.get("message"))

        tools_mgr = None
        tool_config = None
        if mcp_server_names:
            from utils.ai_assistant.mcp_tools import SocaAiAssistantMcpTools

            tools_mgr = SocaAiAssistantMcpTools()
            _connect_resp = tools_mgr.connect_servers(server_names=mcp_server_names)
            if _connect_resp.get("success") is False:
                return SocaError.GENERIC_ERROR(helper=_connect_resp.get("message"))

            if not tools_mgr.has_tools:
                return SocaError.GENERIC_ERROR(
                    helper="No MCP tools available from the configured servers"
                )

            tool_config = tools_mgr.get_bedrock_tool_config()
        else:
            max_tool_rounds = 1

        _max_tokens = self._bounded_int(
            value=max_tokens if max_tokens else self._max_tokens,
            default=MAX_OUTPUT_TOKENS,
            minimum=1,
            maximum=MAX_OUTPUT_TOKENS,
        )
        _temperature = temperature if temperature is not None else self._temperature
        _top_p = top_p if top_p is not None else self._top_p

        inference_config = {"maxTokens": _max_tokens}
        if _temperature is not None:
            inference_config["temperature"] = _temperature
        if _top_p is not None:
            inference_config["topP"] = _top_p

        if messages:
            _bedrock_messages = [
                {"role": m["role"], "content": [{"text": m["content"]}]}
                for m in messages
            ]
        else:
            _bedrock_messages = [{"role": "user", "content": [{"text": prompt}]}]

        kwargs = {
            "modelId": self._model_inference_arn,
            "messages": _bedrock_messages,
            "inferenceConfig": inference_config,
        }
        if system_prompt:
            kwargs["system"] = [{"text": system_prompt}]
        if tool_config:
            kwargs["toolConfig"] = tool_config
        if self._guardrail_id and self._guardrail_version:
            kwargs["guardrailConfig"] = {
                "guardrailIdentifier": self._guardrail_id,
                "guardrailVersion": self._guardrail_version,
            }

        _client_response = self._get_client()
        if _client_response.get("success") is False:
            if tools_mgr:
                tools_mgr.cleanup()
            return SocaError.GENERIC_ERROR(helper=_client_response.get("message"))

        _bedrock_client = _client_response.message

        _estimated_input = self._estimated_input_tokens(
            prompt=prompt, messages=messages, system_prompt=system_prompt
        )
        _reservation = self._reserve_tokens(estimate=_estimated_input + _max_tokens)
        if _reservation.get("success") is False:
            if tools_mgr:
                tools_mgr.cleanup()
            return SocaError.GENERIC_ERROR(helper=_reservation.get("message"))
        _reserved = _reservation.get("message")

        def _stream():
            _charged = _reserved
            _actual_total = 0
            try:
                for _round in range(max_tool_rounds):
                    try:
                        response = _bedrock_client.converse_stream(**kwargs)
                    except Exception:
                        # Nothing was billed if Bedrock never took the request.
                        if _actual_total == 0:
                            self._token_usage.increment(tokens_used=-_charged)
                            _charged = 0
                        raise

                    _assistant_content = []
                    _tool_use_block = None
                    _tool_input_json = ""
                    _stop_reason = None

                    for event in response.get("stream", []):
                        if "contentBlockStart" in event:
                            start = event["contentBlockStart"].get("start", {})
                            if "toolUse" in start:
                                _tool_use_block = {
                                    "toolUseId": start["toolUse"]["toolUseId"],
                                    "name": start["toolUse"]["name"],
                                }
                                _tool_input_json = ""
                                yield f"\n\n__TOOL_CALL__: {_tool_use_block['name']}\n"

                        elif "contentBlockDelta" in event:
                            delta = event["contentBlockDelta"].get("delta", {})
                            if "text" in delta:
                                text = delta["text"]
                                _assistant_content.append({"text": text})
                                yield text
                            elif "toolUse" in delta:
                                _tool_input_json += delta["toolUse"].get("input", "")

                        elif "contentBlockStop" in event:
                            if _tool_use_block is not None:
                                try:
                                    tool_input = (
                                        json.loads(_tool_input_json)
                                        if _tool_input_json
                                        else {}
                                    )
                                except json.JSONDecodeError:
                                    tool_input = {}
                                _tool_use_block["input"] = tool_input
                                _assistant_content.append({"toolUse": _tool_use_block})
                                _tool_use_block = None
                                _tool_input_json = ""

                        elif "messageStop" in event:
                            _stop_reason = event["messageStop"].get("stopReason")

                        elif "metadata" in event:
                            self._last_usage = event["metadata"].get("usage")
                            if self._last_usage:
                                # Each round is its own billed call, so rounds accumulate.
                                _actual_total += self._last_usage.get("totalTokens") or (
                                    self._last_usage.get("inputTokens", 0)
                                    + self._last_usage.get("outputTokens", 0)
                                )
                                _charged = _charge_up_to(
                                    token_usage=self._token_usage,
                                    charged=_charged,
                                    total=_actual_total,
                                )

                    if tools_mgr is None or _stop_reason != "tool_use":
                        break

                    _bedrock_messages.append(
                        {"role": "assistant", "content": _assistant_content}
                    )

                    tool_results = []
                    for block in _assistant_content:
                        if "toolUse" in block:
                            tool_name = block["toolUse"]["name"]
                            tool_input = block["toolUse"].get("input", {})
                            tool_use_id = block["toolUse"]["toolUseId"]

                            yield f"__TOOL_EXECUTING__: {tool_name}\n"
                            result_text = str(
                                tools_mgr.execute_tool(
                                    tool_name=tool_name, tool_input=tool_input
                                )
                                or ""
                            )[:MAX_TOOL_RESULT_CHARS]
                            yield f"__TOOL_RESULT__: {tool_name}\n"

                            tool_results.append(
                                {
                                    "toolResult": {
                                        "toolUseId": tool_use_id,
                                        "content": [{"text": result_text}],
                                    }
                                }
                            )

                    _bedrock_messages.append({"role": "user", "content": tool_results})

                    _serialized = SocaCastEngine(
                        data=_bedrock_messages
                    ).serialize_json()
                    if _serialized.get("success") is False:
                        _serialized = SocaCastEngine(
                            data=_bedrock_messages
                        ).cast_as(expected_type=str)
                    _next_round = (
                        _estimated_tokens(text=_serialized.get("message") or "")
                        + _max_tokens
                    )
                    _hold = _actual_total + _next_round - _charged
                    if _hold > 0:
                        _round_reservation = self._reserve_tokens(estimate=_hold)
                        if _round_reservation.get("success") is False:
                            yield f"\n\n[Token quota exceeded, stopping tool loop]\n"
                            break
                        _charged += _round_reservation.get("message")

            finally:
                # An aborted stream never reaches the correction above.
                _charged = _charge_up_to(
                    token_usage=self._token_usage,
                    charged=_charged,
                    total=_actual_total,
                )
                _floor = max(_actual_total, _reserved)
                if _actual_total and _charged > _floor:
                    self._token_usage.increment(tokens_used=_floor - _charged)
                if tools_mgr:
                    tools_mgr.cleanup()

        return _stream()

    @staticmethod
    def _verify_conversation_within_limits(
        prompt: Optional[str],
        messages: Optional[list],
        system_prompt: Optional[str] = None,
    ) -> SocaResponse:
        """Bound the caller-supplied input tokens of a non-KB Bedrock call."""
        if messages and Validators.is_list_length_greater_than(
            value=messages, number=MAX_CONVERSATION_MESSAGES
        ):
            return SocaResponse(
                success=False,
                message=f"Conversation history is limited to {MAX_CONVERSATION_MESSAGES} messages",
            )

        _chars = len(prompt or "") + len(system_prompt or "")
        for _message in messages or []:
            _chars += len(str(_message.get("content") or ""))

        if _chars > MAX_CONVERSATION_CHARS:
            return SocaResponse(
                success=False,
                message=f"Conversation input is limited to {MAX_CONVERSATION_CHARS} characters",
            )

        return SocaResponse(success=True, message=True)

    @staticmethod
    def _estimated_input_tokens(
        prompt: Optional[str],
        messages: Optional[list],
        system_prompt: Optional[str] = None,
    ) -> int:
        """Input-token estimate for a non-KB call, the generated system prompt included."""
        _tokens = _estimated_tokens(text=system_prompt)
        if messages:
            for _message in messages:
                _tokens += _estimated_tokens(text=str(_message.get("content") or ""))
        else:
            _tokens += _estimated_tokens(text=prompt)
        return _tokens

    @staticmethod
    def verify_request_body_size() -> SocaResponse:
        """Bound an AI assistant request body: no global MAX_CONTENT_LENGTH is set."""
        _length = request.content_length
        if _length and Validators.is_int_greater_than(
            value=_length, other=MAX_REQUEST_BODY_BYTES
        ):
            return SocaResponse(
                success=False,
                message=f"Request body is limited to {MAX_REQUEST_BODY_BYTES} bytes",
            )
        # A chunked body declares no length, so the check above passes it and
        # the parse below buffers all of it. Cap the read itself.
        try:
            request.max_content_length = MAX_REQUEST_BODY_BYTES
        except AttributeError:
            if not _length:
                return SocaResponse(
                    success=False,
                    message=f"Request body is limited to {MAX_REQUEST_BODY_BYTES} bytes and must declare its length",
                )
        return SocaResponse(success=True, message=True)

    def _reserve_tokens(self, estimate: int) -> SocaResponse:
        """Hold `estimate` tokens against the daily quota before the model is called.

        The counter is the serialization point: the add is atomic and an add that lands
        over the limit is rolled back, so parallel requests cannot each pass a read-only
        check and then spend past the limit. The caller corrects it with the real usage.
        """
        _limit = self._token_usage.limit
        if _limit.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_limit.get("message"))

        _reserved = max(estimate, 0)
        _added = self._token_usage.increment(tokens_used=_reserved)
        if _added.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_added.get("message"))

        if Validators.is_int_greater_than(
            value=_added.get("message"), other=_limit.get("message")
        ):
            self._token_usage.increment(tokens_used=-_reserved)
            return SocaError.GENERIC_ERROR(
                helper=f"Daily AI token limit exceeded ({_limit.get('message'):,} tokens). Please try again tomorrow."
            )
        return SocaResponse(success=True, message=_reserved)

    @staticmethod
    def _bounded_int(value, default: int, minimum: int, maximum: int) -> int:
        """Clamp a caller-supplied numeric field into [minimum, maximum]."""
        _cast = SocaCastEngine(data=value).cast_as(expected_type=int)
        if _cast.get("success") is False:
            return default
        return min(max(_cast.get("message"), minimum), maximum)

    @staticmethod
    def _kb_estimated_tokens(kwargs: dict, prompt: str, output_text: str) -> int:
        """Estimate tokens billed by a retrieve_and_generate call from its request and output."""
        _vector_config = (
            kwargs.get("retrieveAndGenerateConfiguration", {})
            .get("knowledgeBaseConfiguration", {})
            .get("retrievalConfiguration", {})
            .get("vectorSearchConfiguration", {})
        )
        _number_of_results = _vector_config.get(
            "numberOfResults", KB_DEFAULT_NUMBER_OF_RESULTS
        )
        _prompt_template = (
            kwargs.get("retrieveAndGenerateConfiguration", {})
            .get("knowledgeBaseConfiguration", {})
            .get("generationConfiguration", {})
            .get("promptTemplate", {})
            .get("textPromptTemplate", "")
        )
        _chars = len(prompt or "") + len(_prompt_template) + len(output_text or "")
        return (_chars // CHARS_PER_TOKEN) + (
            _number_of_results * KB_TOKENS_PER_RETRIEVED_CHUNK
        )

    def _reserve_kb_tokens(self, kwargs: dict, prompt: str) -> SocaResponse:
        """Reserve the KB request's input estimate plus its full output allowance."""
        _max_output = (
            kwargs.get("retrieveAndGenerateConfiguration", {})
            .get("knowledgeBaseConfiguration", {})
            .get("generationConfiguration", {})
            .get("inferenceConfig", {})
            .get("textInferenceConfig", {})
            .get("maxTokens", KB_MAX_OUTPUT_TOKENS)
        )
        return self._reserve_tokens(
            estimate=self._kb_estimated_tokens(kwargs=kwargs, prompt=prompt, output_text="")
            + _max_output
        )

    def _build_kb_request(
        self,
        prompt: str,
        knowledge_base_id: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        number_of_results: int = 5,
    ) -> dict:
        """Build the kwargs shared by retrieve_and_generate and retrieve_and_generate_stream."""
        _max_tokens = self._bounded_int(
            value=max_tokens if max_tokens else self._max_tokens,
            default=KB_MAX_OUTPUT_TOKENS,
            minimum=1,
            maximum=KB_MAX_OUTPUT_TOKENS,
        )
        _number_of_results = self._bounded_int(
            value=number_of_results,
            default=KB_DEFAULT_NUMBER_OF_RESULTS,
            minimum=1,
            maximum=KB_MAX_NUMBER_OF_RESULTS,
        )
        _temperature = temperature if temperature is not None else self._temperature

        _text_inference_config = {"maxTokens": _max_tokens}
        if _temperature is not None:
            _text_inference_config["temperature"] = _temperature

        _generation_config = {
            "inferenceConfig": {
                "textInferenceConfig": _text_inference_config,
            }
        }

        if system_prompt:
            # retrieve_and_generate owns the model's "system" field (it renders the RAG
            # template into it), so passing "system" via additionalModelRequestFields is
            # rejected with a ValidationException. Inject the system prompt through the
            # prompt template instead. $search_results$ is mandatory, and
            # $output_format_instructions$ keeps citations in the response.
            _generation_config["promptTemplate"] = {
                "textPromptTemplate": (
                    f"{system_prompt}\n\n"
                    "Answer the user's question using the search results below. "
                    "If the search results do not contain the answer, say so.\n\n"
                    "Here are the search results in numbered order:\n"
                    "$search_results$\n\n"
                    "$output_format_instructions$"
                )
            }

        if self._guardrail_id and self._guardrail_version:
            _generation_config["guardrailConfiguration"] = {
                "guardrailId": self._guardrail_id,
                "guardrailVersion": self._guardrail_version,
            }

        return {
            "input": {"text": prompt},
            "retrieveAndGenerateConfiguration": {
                "type": "KNOWLEDGE_BASE",
                "knowledgeBaseConfiguration": {
                    "knowledgeBaseId": knowledge_base_id,
                    "modelArn": self._model_inference_arn,
                    "retrievalConfiguration": {
                        "vectorSearchConfiguration": {
                            "numberOfResults": _number_of_results,
                        }
                    },
                    "generationConfiguration": _generation_config,
                },
            },
        }

    def converse_with_kb(
        self,
        prompt: str,
        knowledge_base_id: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        number_of_results: int = 5,
    ) -> SocaResponse:
        """Query a Bedrock Knowledge Base and generate a response using RAG.

        Args:
            prompt: The user question.
            knowledge_base_id: The Bedrock Knowledge Base ID to query.
            system_prompt: Optional system instruction.
            max_tokens: Override max tokens for the generation.
            temperature: Override temperature for the generation.
            number_of_results: Number of KB chunks to retrieve (default: 5).
        """
        _kb_check = self._validate_knowledge_base(knowledge_base_id)
        if _kb_check.get("success") is False:
            return _kb_check

        _client_response = self._get_client("bedrock-agent-runtime")
        if _client_response.get("success") is False:
            return _client_response
        else:
            _bedrock_client = _client_response.get("message")

        kwargs = self._build_kb_request(
            prompt=prompt,
            knowledge_base_id=knowledge_base_id,
            system_prompt=system_prompt,
            max_tokens=max_tokens,
            temperature=temperature,
            number_of_results=number_of_results,
        )

        _reservation = self._reserve_kb_tokens(kwargs=kwargs, prompt=prompt)
        if _reservation.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_reservation.get("message"))
        _reserved = _reservation.get("message")

        _accepted = False
        try:
            logger.debug("Calling Bedrock retrieve_and_generate with kwargs: %s", kwargs)
            response = _bedrock_client.retrieve_and_generate(**kwargs)
            _accepted = True
            logger.debug("Bedrock response: %s", response)
            _output_text = response.get("output", {}).get("text", "")
            _charged = self._kb_estimated_tokens(
                kwargs=kwargs, prompt=prompt, output_text=_output_text
            )
            self._last_usage = {
                "inputTokens": 0,
                "outputTokens": 0,
                "totalTokens": _charged,
            }
            if _charged != _reserved:
                self._token_usage.increment(tokens_used=_charged - _reserved)
            return SocaResponse(
                success=True,
                message=_output_text,
                trace=response.get("citations", []),
            )
        except Exception as e:
            logger.error(f"Bedrock Knowledge Base query failed: {e}")
            return SocaError.GENERIC_ERROR(
                helper=f"Bedrock Knowledge Base query failed: {e}"
            )
        finally:
            if not _accepted:
                self._token_usage.increment(tokens_used=-_reserved)

    def converse_with_kb_stream(
        self,
        prompt: str,
        knowledge_base_id: str,
        system_prompt: Optional[str] = None,
        max_tokens: Optional[int] = None,
        temperature: Optional[float] = None,
        number_of_results: int = 5,
    ):
        """Stream a RAG response from a Bedrock Knowledge Base.

        The request is sent eagerly so validation/access errors surface as a SocaResponse
        instead of failing mid-stream.

        Returns a SocaResponse on error, or a generator that yields text chunks on success.
        Caller must check isinstance(result, SocaResponse) before iterating.
        """
        _kb_check = self._validate_knowledge_base(knowledge_base_id)
        if _kb_check.get("success") is False:
            return _kb_check

        _client_response = self._get_client("bedrock-agent-runtime")
        if _client_response.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_client_response.get("message"))
        _bedrock_client = _client_response.get("message")

        kwargs = self._build_kb_request(
            prompt=prompt,
            knowledge_base_id=knowledge_base_id,
            system_prompt=system_prompt,
            max_tokens=max_tokens,
            temperature=temperature,
            number_of_results=number_of_results,
        )

        _reservation = self._reserve_kb_tokens(kwargs=kwargs, prompt=prompt)
        if _reservation.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_reservation.get("message"))
        _reserved = _reservation.get("message")

        try:
            logger.debug(
                "Calling Bedrock retrieve_and_generate_stream with kwargs: %s", kwargs
            )
            response = _bedrock_client.retrieve_and_generate_stream(**kwargs)
        except Exception as e:
            self._token_usage.increment(tokens_used=-_reserved)
            logger.error(f"Bedrock Knowledge Base stream query failed: {e}")
            return SocaError.GENERIC_ERROR(
                helper=f"Bedrock Knowledge Base query failed: {e}"
            )

        def _stream():
            _output_text = []
            try:
                for event in response["stream"]:
                    if "output" in event:
                        text = event["output"].get("text")
                        if text:
                            _output_text.append(text)
                            yield text
            finally:
                _charged = self._kb_estimated_tokens(
                    kwargs=kwargs, prompt=prompt, output_text="".join(_output_text)
                )
                self._last_usage = {
                    "inputTokens": 0,
                    "outputTokens": 0,
                    "totalTokens": _charged,
                }
                if _charged != _reserved:
                    self._token_usage.increment(tokens_used=_charged - _reserved)

        return _stream()

    def invoke_agent_stream(
        self,
        prompt: str,
        session_id: str,
    ):
        """Invoke a Bedrock AgentCore runtime and stream the response.

        Returns a SocaResponse on error, or a generator that yields text chunks on success.
        Caller must check isinstance(result, SocaResponse) before iterating.
        """
        if not self._agent_runtime_id:
            return SocaError.GENERIC_ERROR(
                helper="agent_runtime_id is required for invoke_agent_stream"
            )

        _agent_check = SocaAiAssistantAgents().validate_agent(self._agent_runtime_id)
        if _agent_check.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_agent_check.get("message"))

        _token_check = self._token_usage.verify_quota_available()
        if _token_check.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_token_check.get("message"))

        _client_response = self._get_client("bedrock-agentcore")
        if _client_response.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_client_response.get("message"))

        _agent_client = _client_response.message

        _estimated_input = _estimated_tokens(text=prompt)
        _reservation = self._reserve_tokens(
            estimate=_estimated_input + self._max_tokens
        )
        if _reservation.get("success") is False:
            return SocaError.GENERIC_ERROR(helper=_reservation.get("message"))
        _reserved = _reservation.get("message")

        logger.info(
            f"Invoking AgentCore runtime {self._agent_runtime_id} with session {session_id}"
        )

        _region = SocaConfig(key="/configuration/Region").get_value().message
        _account_id = SocaConfig(key="/configuration/AWSAccountId").get_value().message
        _agent_runtime_arn = f"arn:{_aws_partition(_region)}:bedrock-agentcore:{_region}:{_account_id}:runtime/{self._agent_runtime_id}"

        import json as _json

        _payload = _json.dumps({"prompt": prompt})

        def _stream():
            _charged = _reserved
            _settled_total = 0
            try:
                try:
                    response = _agent_client.invoke_agent_runtime(
                        agentRuntimeArn=_agent_runtime_arn,
                        runtimeSessionId=session_id,
                        payload=_payload,
                    )
                except Exception:
                    # Nothing was billed if AgentCore never took the request.
                    self._token_usage.increment(tokens_used=-_charged)
                    _charged = 0
                    raise

                _streaming_body = response.get("response") or response.get("body")
                if _streaming_body is None:
                    raise RuntimeError(
                        f"No response body found. Keys: {list(response.keys())}"
                    )

                _real_input = 0
                _real_output = 0
                _output_text = []

                for line in _streaming_body.iter_lines():
                    if not line:
                        continue
                    line_str = line.decode("utf-8") if isinstance(line, bytes) else line
                    if not line_str.startswith("data: "):
                        continue

                    try:
                        event_data = _json.loads(line_str[6:])
                        event = event_data.get("event", event_data)

                        if "contentBlockDelta" in event:
                            delta = event["contentBlockDelta"].get("delta", {})
                            text = delta.get("text", "")
                            if text:
                                _output_text.append(text)
                                yield text

                        _step = _agent_step_usage(event=event)
                        if _step:
                            # Each agent step is its own model call: the system
                            # prompt, the tool-use rounds and the tool results
                            # are only visible here.
                            _real_input += _step.get("inputTokens") or 0
                            _real_output += _step.get("outputTokens") or 0
                            _settled_total = _real_input + _real_output
                            _charged = _charge_up_to(
                                token_usage=self._token_usage,
                                charged=_charged,
                                total=_settled_total,
                            )
                            _quota = self._token_usage.verify_quota_available()
                            if _quota.get("success") is False:
                                yield "\n\n[Token quota exceeded, stopping agent stream]\n"
                                break
                    except (_json.JSONDecodeError, ValueError):
                        continue

                # Whole-text estimate, never per delta: a one-token delta is
                # usually 1-3 characters and floors to zero. It is a FLOOR under
                # whatever the agent reported, and the pre-charge is never
                # refunded.
                _estimated_output = _estimated_tokens(text="".join(_output_text))
                _settled_total = max(
                    _real_input + _real_output,
                    _estimated_input + _estimated_output,
                )
                _charged = _charge_up_to(
                    token_usage=self._token_usage,
                    charged=_charged,
                    total=_settled_total,
                )

                self._last_usage = {
                    "inputTokens": _real_input or _estimated_input,
                    "outputTokens": _real_output or _estimated_output,
                    "totalTokens": _charged,
                }

            except Exception as e:
                logger.error(f"Bedrock AgentCore invocation failed: {e}")
                raise
            finally:
                # An aborted stream never reaches the correction above.
                _charge_up_to(
                    token_usage=self._token_usage,
                    charged=_charged,
                    total=_settled_total,
                )

        return _stream()
