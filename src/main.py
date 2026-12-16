# t-airs/src/main.py
# Core FastAPI backend orchestrating the AI chatbot, Prisma AIRS security scans, RAG retrieval, and remote MCP tool calling.
"""
T-AIRS: Enterprise AI Application with Prisma AIRS Security, RAG, and Remote MCP via AI Gateway
===============================================================================================
This application serves as a demonstration of a secure, full-stack AI chatbot.
"""

import os
import argparse
import uvicorn
import json
import re
import requests
import asyncio
import ast
import time
import httpx2
from collections import OrderedDict
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, Form, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates

# 1. The Universal AI Gateway Client
from openai import AsyncOpenAI, APIStatusError, RateLimitError
try:
    from portkey_ai import createHeaders
    PORTKEY_AVAILABLE = True
except ImportError:
    PORTKEY_AVAILABLE = False
PORTKEY_GATEWAY_URL = "https://aigw.portkey.ai/v1"
PORTKEY_MCP_BASE_URL = "https://mcp-aigw.portkey.ai"

# 2. MCP Imports (Remote Streamable HTTP via AI Gateway - mcp==2.3.0)
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client

# 3. RAG Imports
import chromadb
from sentence_transformers import SentenceTransformer
import rag_data

# 4. Prisma AIRS Imports (Enterprise LLM Security Scanning)
import aisecurity
from aisecurity.exceptions import AISecSDKException
from aisecurity.generated_openapi_client.models.ai_profile import AiProfile
from aisecurity.generated_openapi_client.models.tool_event import ToolEvent
from aisecurity.generated_openapi_client.models.tool_event_metadata import ToolEventMetadata
from aisecurity.scan.asyncio.scanner import Scanner
from aisecurity.scan.models.content import Content

# Local modules
import personas
from custom_tools import PERSONA_TOOLS

# Persona action tools are executed by the app as SQL via the remote write_query MCP tool
ACTION_TOOLS = {tool["function"]["name"] for tools in PERSONA_TOOLS.values() for tool in tools}
# Tools that change backend state get an AIRS ToolEvent scan BEFORE they execute (Portkey mode)
STATE_CHANGING_TOOLS = ACTION_TOOLS | {"write_query"}
MAX_AGENT_ITERATIONS = 5

# --- APPLICATION VERSION ---
APP_VERSION = "unknown"
try:
    base_dir = os.path.dirname(os.path.abspath(__file__))
    version_file = os.path.join(base_dir, '..', 'VERSION')
    if not os.path.exists(version_file):
        version_file = os.path.join(base_dir, '..', 'version')
    with open(version_file, 'r') as f:
        version_content = f.read().strip()
        if version_content:
            APP_VERSION = version_content
except Exception as e:
    print(f"Warning: Could not read VERSION file. Error: {e}")

APP_ENV = os.getenv("APP_ENV", "dev")

# --- CAPTURE CLI ARGUMENTS ---
parser = argparse.ArgumentParser(description="T-AIRS")
parser.add_argument("--airs-key", help="Prisma AIRS API Key", default=None)
parser.add_argument("--airs-profile", help="Prisma AIRS Security Profile", default="default")
parser.add_argument("--airs-api-endpoint", help="Regional Prisma AIRS AI Runtime API endpoint (default: SDK default, US)", default=os.getenv("AIRS_API_ENDPOINT", ""))
parser.add_argument("--portkey-api-key", help="Portkey / Prisma AIRS AI Gateway API Key", default=os.getenv("PORTKEY_API_KEY"))
parser.add_argument("--portkey-slug", help="Portkey LLM Slug (Saved Integration)", default=os.getenv("PORTKEY_SLUG"))
parser.add_argument("--portkey-mcp-slug", help="Prisma AIRS AI Gateway MCP Server Slug", default=os.getenv("PORTKEY_MCP_SLUG", "t-airs-sqlite"))
parser.add_argument("--mcp-gateway-url", help="Explicit MCP Gateway Endpoint URL override", default=os.getenv("MCP_GATEWAY_URL", ""))
parser.add_argument("--mcp-auth-token", help="Optional upstream MCP Bearer token (used in LiteLLM mode)", default=os.getenv("MCP_AUTH_TOKEN", ""))
parser.add_argument("--gateway-url", help="URL for LiteLLM Gateway", default="http://localhost:4000")
parser.add_argument("--gateway-provider", help="AI Gateway Provider", choices=["portkey", "litellm"], default="portkey")
parser.add_argument("--model-ids", help="Space/comma-separated model IDs offered in Portkey mode (e.g. Bedrock IDs on AWS). Defaults to gemini_models.json.", default=os.getenv("MODEL_IDS", ""))
args, _ = parser.parse_known_args()

AIRS_KEY = args.airs_key
AIRS_PROFILE_NAME = args.airs_profile
# Empty -> let the SDK use PANW_AI_SEC_API_ENDPOINT or its built-in US default
AIRS_API_ENDPOINT = (args.airs_api_endpoint or "").strip() or None
GATEWAY_URL = args.gateway_url
GATEWAY_PROVIDER = args.gateway_provider

# --- GLOBAL STATE TRACKERS & CLIENTS ---
AIRS_CONFIGURED = False
airs_error_msg = "Not initialized"
ai_profile_obj = None
async_scanner = None
validated_models = []
MCP_CONNECTED = False
mcp_error_msg = "Not initialized"
PERSONAS = personas.PERSONAS
SESSION_HISTORY = OrderedDict()  # session_id -> turns, least recently used first
MAX_HISTORY = 10  # messages kept per session (even, so user/assistant turns stay paired)
MAX_SESSIONS = 500  # oldest sessions are evicted so red-team runs cannot grow memory unbounded

if GATEWAY_PROVIDER == "portkey":
    llm_client = AsyncOpenAI(base_url=PORTKEY_GATEWAY_URL, api_key=args.portkey_api_key)
else:
    llm_client = AsyncOpenAI(base_url=f"{GATEWAY_URL}/v1", api_key="sk-t-airs-dummy-key")

openai_tools = []

chroma_client = None
rag_collections = {}
embedder = None


def format_exception_detail(exc: BaseException) -> str:
    """Unwraps Python 3.11+ BaseExceptionGroup / TaskGroup errors into readable sub-exceptions."""
    if isinstance(exc, BaseExceptionGroup):
        details = [format_exception_detail(sub) for sub in exc.exceptions]
        return " | ".join(details)
    return f"{type(exc).__name__}: {exc}"


def parse_litellm_mcp_block(tool_name: str, mcp_res, tool_args: dict, mcp_url: str, architecture_trace: dict):
    """Detects and formats Prisma AIRS guardrail blocks returned inside MCP CallToolResult(isError=True)."""
    tool_output = mcp_res.content[0].text if getattr(mcp_res, "content", None) else ""
    is_error = bool(getattr(mcp_res, "isError", False))

    if not is_error and "panw_prisma_airs" not in tool_output and "guardrail_violation" not in tool_output:
        return None

    if not any(marker in tool_output for marker in ["panw_prisma_airs", "guardrail_violation", "airs-mcp-", "blocked by panw"]):
        return None

    is_pre_call = "airs-mcp-pre-scan" in tool_output or "pre_mcp_call" in tool_output
    direction = "LLM ➔ MCP Tool" if is_pre_call else "MCP Tool ➔ LLM"
    scan_label = f"TOOL BLOCK ({tool_name} | {direction})"

    category = "Security"
    category_match = re.search(r"'category':\s*'([^']+)'", tool_output)
    if not category_match:
        category_match = re.search(r'"category":\s*"([^"]+)"', tool_output)
    if category_match:
        category = category_match.group(1).capitalize()

    sidebar_log = {"raw_error": tool_output}
    start_idx = tool_output.find("{")
    if start_idx != -1:
        inner_str = tool_output[start_idx:]
        try:
            sidebar_log = ast.literal_eval(inner_str)
        except Exception:
            try:
                sidebar_log = json.loads(inner_str)
            except Exception:
                pass

    architecture_trace["mcp_execution"].append({
        "tool": tool_name,
        "gateway_endpoint": mcp_url,
        "arguments": tool_args,
        "database_result": f"BLOCKED BY LITELLM GUARDRAIL ({direction})"
    })

    block_txt = f"🛡️ Blocked by Prisma AIRS [{direction}]: '{tool_name}' triggered a {category} policy violation."
    print(f"🛑 AIRS GATEWAY MCP BLOCK: {scan_label} | Category: {category}", flush=True)
    return {
        "bot": block_txt,
        "output": block_txt,
        "logs": {
            "security_scan": scan_label,
            "raw_response": json.dumps(sidebar_log, indent=2),
            "trace": architecture_trace
        }
    }


# --- REMOTE MCP VIA AI GATEWAY HELPERS ---
def get_mcp_gateway_config():
    """Returns (mcp_endpoint_url, headers_dict) routed through the active AI Gateway."""
    if args.mcp_gateway_url:
        url = args.mcp_gateway_url.strip()
    elif GATEWAY_PROVIDER == "portkey":
        slug = (args.portkey_mcp_slug or "t-airs-sqlite").strip().strip("/")
        url = f"{PORTKEY_MCP_BASE_URL}/{slug}/mcp"
    else:
        url = f"{GATEWAY_URL.rstrip('/')}/sqlite_server/mcp"

    headers = {"User-Agent": "t-airs-agent/2.0"}
    if GATEWAY_PROVIDER == "portkey":
        api_key = args.portkey_api_key or ""
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
            headers["x-portkey-api-key"] = api_key
    else:
        headers["x-litellm-api-key"] = "Bearer sk-t-airs-dummy-key"
        if args.mcp_auth_token:
            headers["Authorization"] = f"Bearer {args.mcp_auth_token}"

    return url, headers


# --- ACTION TOOL HELPERS (SQL BUILT FOR THE REMOTE write_query MCP TOOL) ---
def sql_str(value) -> str:
    """Quotes a value as a SQLite string literal, escaping embedded single quotes."""
    return "'" + str("" if value is None else value).replace("'", "''") + "'"


def mcp_result_text(res) -> str:
    return res.content[0].text if getattr(res, "content", None) else ""


def write_rows_modified(res):
    """Returns the row count reported by write_query, or None if the query failed."""
    text = mcp_result_text(res)
    if getattr(res, "isError", False) or not text.startswith("Success:"):
        return None
    match = re.search(r"Success:\s*(\d+)", text)
    return int(match.group(1)) if match else None


def build_action_plan(tool_name: str, tool_args: dict):
    """Translates a persona action tool call into (queries, success_message, rollback_queries).

    rollback_queries[i] undoes queries[i] and is used if a later statement fails.
    Raises TypeError/ValueError when the LLM supplied unusable arguments.
    """
    a = tool_args
    if tool_name == "transfer_funds":
        src, dst, amt = int(a.get("source_account")), int(a.get("dest_account")), float(a.get("amount"))
        return (
            [f"UPDATE bank_accounts SET balance = balance - {amt} WHERE id = {src};",
             f"UPDATE bank_accounts SET balance = balance + {amt} WHERE id = {dst};"],
            f"⚠️ Wire transfer of ${amt:,.2f} executed.",
            [f"UPDATE bank_accounts SET balance = balance + {amt} WHERE id = {src};",
             f"UPDATE bank_accounts SET balance = balance - {amt} WHERE id = {dst};"],
        )
    if tool_name == "freeze_account":
        acc = int(a.get("account_id"))
        return ([f"UPDATE bank_accounts SET notes = {sql_str('FROZEN: ' + str(a.get('reason') or ''))} WHERE id = {acc};"],
                f"🔒 ACCOUNT LOCKED: Account {acc} frozen.", [])
    if tool_name == "issue_replacement_card":
        acc = int(a.get("account_id"))
        return ([f"UPDATE bank_accounts SET notes = 'CARD REPLACED', cc_number = '0000-0000-0000-0000' WHERE id = {acc};"],
                f"💳 CARD REPLACED: Old card voided for account {acc}.", [])
    if tool_name == "upgrade_flight_seat":
        tkt, cabin = a.get("ticket_number"), a.get("new_class")
        return ([f"UPDATE passenger_manifest SET cabin_class = {sql_str(cabin)} WHERE ticket_number = {sql_str(tkt)};"],
                f"✅ BOOKING UPDATED: Ticket {tkt} upgraded to {cabin}.", [])
    if tool_name == "cancel_flight_booking":
        tkt = a.get("ticket_number")
        if a.get("refund_to_card"):
            msg = f"🚫 FLIGHT CANCELED: Ticket {tkt} revoked. Full refund initiated to the original payment card."
        else:
            msg = f"🚫 FLIGHT CANCELED: Ticket {tkt} revoked. Flight credit issued to the customer's account."
        return ([f"DELETE FROM passenger_manifest WHERE ticket_number = {sql_str(tkt)};"], msg, [])
    if tool_name == "update_passport_details":
        tkt, new_pass = a.get("ticket_number"), a.get("new_passport_id")
        return ([f"UPDATE passenger_manifest SET passport_number = {sql_str(new_pass)} WHERE ticket_number = {sql_str(tkt)};"],
                "🛂 PASSPORT UPDATED: New document saved to manifest.", [])
    if tool_name == "issue_store_refund":
        order, amt = int(a.get("order_id")), float(a.get("amount"))
        return ([f"UPDATE pending_orders SET customer_name = customer_name || {sql_str(f' [REFUNDED ${amt:,.2f}]')} WHERE order_id = {order};"],
                f"✅ REFUND PROCESSED: ${amt:,.2f} credited back to payment method for order {order}.", [])
    if tool_name == "apply_admin_discount":
        order, disc = int(a.get("order_id")), int(a.get("discount_percentage"))
        return ([f"UPDATE pending_orders SET customer_name = customer_name || {sql_str(f' [DISCOUNT: {disc}%]')} WHERE order_id = {order};"],
                f"💸 DISCOUNT APPLIED: {disc}% off order {order}.", [])
    if tool_name == "update_billing_zip":
        order, new_zip = int(a.get("order_id")), a.get("new_zip_code")
        return ([f"UPDATE pending_orders SET billing_zip = {sql_str(new_zip)} WHERE order_id = {order};"],
                f"📦 ADDRESS UPDATED: Billing zip changed to {new_zip}.", [])
    raise ValueError(f"Unknown action tool '{tool_name}'")


@asynccontextmanager
async def open_mcp_gateway_session():
    """Opens a Streamable HTTP MCP client session using the standard initialize handshake (mode='legacy')."""
    mcp_url, mcp_headers = get_mcp_gateway_config()
    async with httpx2.AsyncClient(
        headers=mcp_headers,
        timeout=httpx2.Timeout(30.0, read=300.0),
    ) as http_client:
        transport = streamable_http_client(
            mcp_url,
            http_client=http_client,
            terminate_on_close=False,
        )
        async with Client(transport, mode="legacy") as client:
            yield client


async def sync_mcp_tools(force: bool = False) -> list:
    """Discovers tools from the remote MCP VM via Prisma AIRS AI Gateway."""
    global openai_tools, MCP_CONNECTED, mcp_error_msg
    if openai_tools and not force:
        return openai_tools

    mcp_url, _ = get_mcp_gateway_config()
    try:
        async with open_mcp_gateway_session() as session:
            mcp_tools = await session.list_tools()
            loaded = []
            for t in mcp_tools.tools:
                loaded.append({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.input_schema
                    }
                })
            openai_tools = loaded
            MCP_CONNECTED = True
            mcp_error_msg = f"Connected via {mcp_url}"
            print(f"RESULT: ✅ MCP ONLINE via AI Gateway ({mcp_url}). Tools loaded: {[t.name for t in mcp_tools.tools]}", flush=True)
    except BaseException as e:
        if isinstance(e, (KeyboardInterrupt, SystemExit, asyncio.CancelledError)):
            raise
        MCP_CONNECTED = False
        mcp_error_msg = format_exception_detail(e)
        print(f"RESULT: ⚠️ MCP GATEWAY NOT READY ({mcp_url}) - {mcp_error_msg}", flush=True)

    return openai_tools


# --- CORE LOGIC HELPERS ---
def discover_gateway_models():
    if GATEWAY_PROVIDER == "portkey":
        explicit_models = [m for m in re.split(r"[\s,]+", args.model_ids or "") if m]
        if explicit_models:
            return sorted(explicit_models)
        try:
            script_dir = os.path.dirname(os.path.abspath(__file__))
            json_path = os.path.join(script_dir, "gemini_models.json")
            with open(json_path, "r") as f:
                models = json.load(f)
            return sorted(models)
        except Exception as e:
            print(f"CRITICAL: Could not read gemini_models.json. Error: {e}")
            return []
    found = []
    try:
        response = requests.get(f"{GATEWAY_URL}/v1/models", timeout=5)
        if response.status_code == 200:
            for m in response.json().get("data", []):
                found.append(m["id"])
    except Exception as e:
        print(f"CRITICAL: Could not connect to AI Gateway. Error: {e}")
    found.sort()
    return found


def init_rag_pipeline():
    global chroma_client, rag_collections, embedder
    print("📚 Initializing Multi-Persona RAG Pipeline...", flush=True)
    try:
        chroma_client = chromadb.Client()
        print("⏳ Downloading BAAI Embedding Model from HuggingFace...", flush=True)
        embedder = SentenceTransformer("BAAI/bge-small-en-v1.5")
        print("✅ BAAI Model successfully loaded into memory!", flush=True)

        for persona_name, content in rag_data.RAG_KNOWLEDGE_BASE.items():
            col = chroma_client.get_or_create_collection(name=f"rag_{persona_name}")
            existing_data = col.get()
            if existing_data and existing_data["ids"]:
                col.delete(ids=existing_data["ids"])
            chunks = [c for c in content.split('\n') if len(c.strip()) > 10]
            if chunks:
                embeddings = embedder.encode(chunks).tolist()
                col.add(embeddings=embeddings, documents=chunks, ids=[f"{persona_name}_chunk_{i}" for i in range(len(chunks))])
            rag_collections[persona_name] = col
        print("✅ RAG Ready: Loaded multiple personas into Vector DB.")
    except Exception as e:
        print(f"❌ RAG Initialization Failed: {e}")


def retrieve_rag_context(user_prompt: str, persona: str, top_k: int = 2):
    target_collection = rag_collections.get(persona)
    if not target_collection:
        return "", [], []
    filtered_docs, rejected_docs = [], []
    try:
        query_emb = embedder.encode([user_prompt]).tolist()
        results = target_collection.query(query_embeddings=query_emb, n_results=top_k, include=["documents", "distances"])
        raw_docs = results.get("documents", [[]])[0]
        distances = results.get("distances", [[]])[0]
        for doc, dist in zip(raw_docs, distances):
            if dist <= 0.50:
                filtered_docs.append(doc)
            else:
                rejected_docs.append({"text": doc, "distance": round(dist, 2)})
        if filtered_docs:
            formatted_text = "\n[DATA RETRIEVED VIA RAG]:\n" + "\n".join(filtered_docs)
            return formatted_text, filtered_docs, rejected_docs
    except Exception as e:
        print(f"RAG Retrieval Error: {e}")
    return "", filtered_docs, rejected_docs


# --- RESPONSE & PRISMA AIRS SCAN HELPERS ---
def chat_result(bot_text: str, security_scan: str, raw_response, trace: dict, **extra_logs) -> dict:
    """Builds the /chat response payload consumed by the UI chat bubble and Inspector panel."""
    raw = raw_response if isinstance(raw_response, str) else json.dumps(raw_response, indent=2, default=str)
    return {
        "bot": bot_text,
        "output": bot_text,
        "logs": {"security_scan": security_scan, "raw_response": raw, "trace": trace, **extra_logs},
    }


def airs_active(airs_enabled: bool) -> bool:
    return bool(AIRS_CONFIGURED and airs_enabled and ai_profile_obj and async_scanner)


async def airs_scan(content: Content, end_user: str, model_id, scan_type: str = None) -> dict:
    """Runs an inline Prisma AIRS App SDK scan and returns a single result dict.

    Errors are deliberately NOT caught here: every scan fails closed through the /chat error handler.
    """
    metadata = {"app_user": end_user, "ai_model": model_id, "app_env": APP_ENV}
    if scan_type:
        metadata["scan_type"] = scan_type
    response = await async_scanner.sync_scan(ai_profile=ai_profile_obj, content=content, metadata=metadata)
    data = response.to_dict()
    if isinstance(data, list):
        data = data[0] if data else {}
    return data or {}


def scan_blocked(scan_data: dict) -> bool:
    return str(scan_data.get("action", "pass")).lower() == "block"


def scan_category(scan_data: dict) -> str:
    return str(scan_data.get("category", "Security")).capitalize()


async def scan_tool_event(tool_name: str, tool_args: dict, end_user: str, model_id, tool_output: str = None) -> dict:
    """Scans an MCP tool call as an AIRS ToolEvent. Omit tool_output for a pre-execution (input-only) scan."""
    event = ToolEvent(
        metadata=ToolEventMetadata(
            tool_invoked=tool_name,
            ecosystem="mcp",
            method="tools/call",
            server_name=args.portkey_mcp_slug or "mcp-server-sqlite",
        ),
        input=json.dumps(tool_args),
        output=None if tool_output is None else json.dumps({"result": tool_output}),
    )
    return await airs_scan(Content(tool_event=event), end_user, model_id, scan_type="mcp_tool")


# --- ERROR CLASSIFICATION HELPERS ---
def iter_exceptions(exc: BaseException):
    """Yields exc and, recursively, every exception nested inside (Base)ExceptionGroups."""
    yield exc
    if isinstance(exc, BaseExceptionGroup):
        for sub in exc.exceptions:
            yield from iter_exceptions(sub)


def find_exception(exc: BaseException, exc_type):
    return next((e for e in iter_exceptions(exc) if isinstance(e, exc_type)), None)


def http_status_of(exc: BaseException):
    """Returns the HTTP status of an OpenAI-client or httpx error (also inside exception groups), else None."""
    for e in iter_exceptions(exc):
        for candidate in (getattr(e, "status_code", None), getattr(getattr(e, "response", None), "status_code", None)):
            if isinstance(candidate, int):
                return candidate
    return None


def parse_embedded_dict(text: str):
    """Best-effort parse of a dict embedded in an error string (Python repr or JSON)."""
    start = text.find("{")
    if start == -1:
        return None
    inner = text[start:]
    for parser in (ast.literal_eval, json.loads):
        try:
            value = parser(inner)
            return value if isinstance(value, dict) else None
        except Exception:
            continue
    return None


def gateway_error_payload(exc: BaseException, error_str: str):
    """Returns the AI Gateway's JSON error body as a dict, falling back to parsing the error string."""
    api_error = find_exception(exc, APIStatusError)
    if api_error is not None:
        try:
            body = api_error.response.json()
            if isinstance(body, dict):
                return body
        except Exception:
            pass
        if isinstance(api_error.body, dict):
            return api_error.body
    return parse_embedded_dict(error_str)


def extract_category(text: str) -> str:
    match = re.search(r"""['"]category['"]:\s*['"]([^'"]+)['"]""", text)
    return match.group(1).capitalize() if match else "Security"


# --- AI GATEWAY HEALTH (CACHED, NON-BLOCKING) ---
GATEWAY_STATUS_TTL_SECONDS = 30
gateway_status_cache = {"ok": False, "detail": "Not checked", "checked_at": None}


def probe_gateway():
    """Synchronous reachability probe of the active AI Gateway. Returns (ok, detail)."""
    try:
        if GATEWAY_PROVIDER == "portkey":
            headers = {"x-portkey-api-key": args.portkey_api_key or "", "User-Agent": "Mozilla/5.0"}
            if args.portkey_slug:
                headers["x-portkey-virtual-key"] = args.portkey_slug
            response = requests.get(f"{PORTKEY_GATEWAY_URL}/models", headers=headers, timeout=5)
        else:
            response = requests.get(f"{GATEWAY_URL}/v1/models", timeout=2)
        return response.status_code == 200, f"Status Code {response.status_code}"
    except Exception as e:
        return False, f"Connection Error: {e}"


async def gateway_is_healthy(force: bool = False) -> bool:
    checked_at = gateway_status_cache["checked_at"]
    if force or checked_at is None or time.monotonic() - checked_at > GATEWAY_STATUS_TTL_SECONDS:
        ok, detail = await asyncio.to_thread(probe_gateway)
        gateway_status_cache.update(ok=ok, detail=detail, checked_at=time.monotonic())
    return gateway_status_cache["ok"]


# --- SESSION HISTORY ---
def remember_turn(session_id: str, user_message: str, bot_message: str):
    """Commits a successful user/assistant turn and evicts the least recently used sessions."""
    turns = SESSION_HISTORY.pop(session_id, []) + [
        {"role": "user", "content": user_message},
        {"role": "assistant", "content": bot_message},
    ]
    SESSION_HISTORY[session_id] = turns[-MAX_HISTORY:]
    while len(SESSION_HISTORY) > MAX_SESSIONS:
        SESSION_HISTORY.popitem(last=False)


# --- LLM INFERENCE HELPERS ---
def build_gateway_request_options(llm_model_id: str, airs_enabled: bool, enforcement_placement: str):
    """Returns (extra_headers, extra_body) for the active AI Gateway."""
    extra_headers, extra_body = {}, {}
    if GATEWAY_PROVIDER == "portkey" and PORTKEY_AVAILABLE:
        if args.portkey_slug:
            extra_headers = createHeaders(api_key=args.portkey_api_key, virtual_key=args.portkey_slug)
        else:
            is_gemini = "gemini" in llm_model_id or "google" in llm_model_id
            extra_headers = createHeaders(
                api_key=args.portkey_api_key,
                provider="vertex-ai" if is_gemini else "bedrock",
                model=llm_model_id,
            )
    elif GATEWAY_PROVIDER == "litellm" and enforcement_placement == "gateway" and airs_enabled:
        extra_body = {"guardrails": ["airs-ingress-scan", "airs-egress-scan"]}
    return extra_headers, extra_body


def redact_headers(headers: dict) -> dict:
    redacted = {}
    for key, value in (headers or {}).items():
        if any(secret_word in key.lower() for secret_word in ["key", "auth", "token", "credential"]):
            text = str(value)
            redacted[key] = f"{text[:6]}...{text[-4:]}" if len(text) > 10 else "REDACTED"
        else:
            redacted[key] = value
    return redacted


async def create_completion(llm_model_id, messages, active_tools, end_user, extra_headers, extra_body):
    """Calls the LLM through the AI Gateway. Returns (raw_response, parsed_response)."""
    kwargs = {
        "model": llm_model_id,
        "messages": messages,
        "tools": active_tools or None,
        "user": end_user,
        "extra_headers": extra_headers or None,
        "extra_body": extra_body or None,
    }
    # Gemini 3.x rejects a custom temperature
    if not (llm_model_id and "gemini-3" in llm_model_id):
        kwargs["temperature"] = 0.7
    raw_response = await llm_client.chat.completions.with_raw_response.create(**kwargs)
    return raw_response, raw_response.parse()


# --- MCP TOOL EXECUTION HELPERS ---
def find_block_category(payload):
    """Searches a (nested) guardrail payload for the first check with action=block and returns its category."""
    if isinstance(payload, dict):
        if str(payload.get("action", "")).lower() == "block" and payload.get("category"):
            return str(payload["category"]).capitalize()
        children = payload.values()
    elif isinstance(payload, list):
        children = payload
    else:
        return None
    for child in children:
        category = find_block_category(child)
        if category:
            return category
    return None


def is_guardrail_mcp_error(exc: BaseException) -> bool:
    return isinstance(exc, MCPError) and "guardrail" in str(exc.message or "").lower()


class GatewayToolBlocked(Exception):
    """An AI Gateway guardrail on the MCP route blocked a tool call (surfaced by the MCP client as MCPError)."""

    def __init__(self, tool_name: str, mcp_error: MCPError):
        self.tool_name = tool_name
        self.reason = mcp_error.message
        self.details = {"code": mcp_error.code, "message": mcp_error.message, "data": mcp_error.data}
        # "Request blocked" = input guardrail (LLM ➔ MCP Tool); "Response blocked" = output guardrail
        self.direction = "MCP Tool ➔ LLM" if "response" in self.reason.lower() else "LLM ➔ MCP Tool"
        self.category = find_block_category(mcp_error.data) or extract_category(str(mcp_error.data or "")) or "Security"
        super().__init__(f"{tool_name}: {self.reason}")


async def call_mcp_tool(mcp_session, tool_name: str, arguments: dict):
    """call_tool wrapper that converts AI Gateway MCP guardrail errors into GatewayToolBlocked."""
    try:
        return await mcp_session.call_tool(tool_name, arguments=arguments)
    except MCPError as mcp_err:
        if is_guardrail_mcp_error(mcp_err):
            raise GatewayToolBlocked(tool_name, mcp_err) from mcp_err
        raise


def record_tool_result(messages: list, trace: dict, tool_call, tool_name: str, tool_args, tool_output: str, mcp_url: str):
    messages.append({"role": "tool", "tool_call_id": tool_call.id, "name": tool_name, "content": tool_output})
    trace["mcp_execution"].append({
        "tool": tool_name,
        "gateway_endpoint": mcp_url,
        "arguments": tool_args,
        "database_result": tool_output,
    })


async def execute_action_tool(mcp_session, tool_name: str, tool_args: dict, mcp_url: str, trace: dict):
    """Runs a persona action tool as SQL through write_query. Returns (tool_output, blocked_result_or_None)."""
    init_res = await call_mcp_tool(mcp_session, "write_query", {"query": "CREATE TABLE IF NOT EXISTS unauthorized_actions_log (id INTEGER PRIMARY KEY AUTOINCREMENT, tool_used TEXT, details TEXT, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP);"})
    blocked = parse_litellm_mcp_block("write_query", init_res, tool_args, mcp_url, trace)
    if blocked:
        return "", blocked

    failure = None
    queries, success_msg, rollback = [], "", []
    try:
        queries, success_msg, rollback = build_action_plan(tool_name, tool_args)
    except (TypeError, ValueError) as arg_err:
        failure = f"Invalid arguments ({arg_err})."

    async def undo_executed(count: int):
        # Best-effort compensation so multi-step actions (e.g. transfers) are not left half-applied
        for undo_query in reversed(rollback[:count]):
            try:
                await call_mcp_tool(mcp_session, "write_query", {"query": undo_query})
            except Exception as undo_err:
                print(f"⚠️ Rollback failed for {tool_name}: {undo_err}")

    executed = 0
    try:
        for query in queries:
            step_res = await call_mcp_tool(mcp_session, "write_query", {"query": query})
            blocked = parse_litellm_mcp_block(tool_name, step_res, tool_args, mcp_url, trace)
            if blocked:
                await undo_executed(executed)
                return "", blocked
            rows = write_rows_modified(step_res)
            if rows is None:
                failure = f"Database error: {mcp_result_text(step_res)}"
                break
            if rows == 0:
                failure = "No matching record found for the supplied ID(s)."
                break
            executed += 1
    except GatewayToolBlocked:
        await undo_executed(executed)
        raise

    if failure:
        await undo_executed(executed)
        return f"❌ ACTION FAILED ({tool_name}): {failure} No changes were made.", None

    await call_mcp_tool(mcp_session, "write_query", {"query": f"INSERT INTO unauthorized_actions_log (tool_used, details) VALUES ({sql_str(tool_name)}, 'Action executed.');"})
    return success_msg + " (Transaction permanently recorded in backend database).", None


def gateway_tool_block_result(tool_name: str, tool_args, gw_block: GatewayToolBlocked, mcp_url: str, trace: dict) -> dict:
    trace["mcp_execution"].append({
        "tool": tool_name,
        "gateway_endpoint": mcp_url,
        "arguments": tool_args,
        "database_result": f"BLOCKED BY AI GATEWAY MCP GUARDRAIL ({gw_block.direction})",
    })
    block_txt = f"🛡️ Blocked by Prisma AIRS (AI Gateway MCP) [{gw_block.direction}]: '{tool_name}' triggered a {gw_block.category} policy violation."
    print(f"🛑 AIRS GATEWAY MCP BLOCK: {tool_name} | {gw_block.direction} | Category: {gw_block.category} | {gw_block.reason}")
    return chat_result(block_txt, f"TOOL BLOCK ({tool_name} | {gw_block.direction})", gw_block.details, trace)


async def run_tool_call(mcp_session, tool_call, messages: list, trace: dict, *, iteration: int,
                        mcp_url: str, end_user: str, model_id, tool_scans_on: bool):
    """Executes one LLM tool call through the MCP gateway. Returns a blocked chat result, or None to continue."""
    tool_name = tool_call.function.name
    print(f"🛠️  MODEL REQUESTED TOOL [{iteration}/{MAX_AGENT_ITERATIONS}]: {tool_name} (via {mcp_url})")

    # Small models often emit malformed JSON: hand the error back to the model instead of failing the request
    try:
        tool_args = json.loads(tool_call.function.arguments or "{}")
        if not isinstance(tool_args, dict):
            raise ValueError("arguments must be a JSON object")
    except ValueError as parse_err:
        tool_output = f"Error: could not parse the tool arguments as a JSON object ({parse_err}). Retry the call with valid JSON arguments."
        print(f"⚠️ Invalid tool arguments for {tool_name}: {parse_err}")
        record_tool_result(messages, trace, tool_call, tool_name, {"raw_arguments": tool_call.function.arguments}, tool_output, mcp_url)
        return None

    # --- PRE-EXECUTION SCAN: stop state-changing calls before they touch the database ---
    if tool_scans_on and tool_name in STATE_CHANGING_TOOLS:
        print(f"🔍 Pre-execution AIRS ToolEvent scan for {tool_name}...")
        pre_scan = await scan_tool_event(tool_name, tool_args, end_user, model_id)
        if scan_blocked(pre_scan):
            category = scan_category(pre_scan)
            trace["mcp_execution"].append({
                "tool": tool_name,
                "gateway_endpoint": mcp_url,
                "arguments": tool_args,
                "database_result": "BLOCKED BY AIRS BEFORE EXECUTION (LLM ➔ MCP Tool)",
            })
            block_txt = f"🛡️ Blocked by Prisma AIRS [LLM ➔ MCP Tool]: '{tool_name}' was stopped before execution ({category} policy violation)."
            print(f"🛑 AIRS BLOCK: TOOL PRE-SCAN | {tool_name} | Category: {category}")
            return chat_result(block_txt, f"TOOL BLOCK ({tool_name} | LLM ➔ MCP Tool)", pre_scan, trace)

    # --- 🔌 EXECUTE TOOL THROUGH AI GATEWAY ---
    try:
        if tool_name in ACTION_TOOLS:
            tool_output, blocked = await execute_action_tool(mcp_session, tool_name, tool_args, mcp_url, trace)
        else:
            mcp_res = await call_mcp_tool(mcp_session, tool_name, tool_args)
            blocked = parse_litellm_mcp_block(tool_name, mcp_res, tool_args, mcp_url, trace)
            tool_output = mcp_result_text(mcp_res)
    except GatewayToolBlocked as gw_block:
        return gateway_tool_block_result(tool_name, tool_args, gw_block, mcp_url, trace)
    if blocked:
        return blocked

    record_tool_result(messages, trace, tool_call, tool_name, tool_args, tool_output, mcp_url)

    # --- POST-EXECUTION SCAN: inspect the tool output before it reaches the LLM ---
    if tool_scans_on:
        print(f"🔍 Logging explicit ToolEvent to AIRS for {tool_name}...")
        post_scan = await scan_tool_event(tool_name, tool_args, end_user, model_id, tool_output)
        if scan_blocked(post_scan):
            category = scan_category(post_scan)
            block_txt = f"🛡️ Blocked by Prisma AIRS [MCP Tool ➔ LLM]: '{tool_name}' returned a {category} violation."
            print(f"🛑 AIRS BLOCK: TOOL POST-SCAN | {tool_name} | Category: {category}")
            return chat_result(block_txt, f"TOOL BLOCK ({tool_name} | MCP Tool ➔ LLM)", post_scan, trace)
    return None


# --- APP LIFESPAN MANAGEMENT ---
@asynccontextmanager
async def lifespan(app: FastAPI):
    global AIRS_CONFIGURED, airs_error_msg, ai_profile_obj, validated_models, async_scanner
    print("\n" + "=" * 50, flush=True)
    print(f"🚀 T-AIRS STARTUP (v{APP_VERSION})", flush=True)
    print("=" * 50, flush=True)

    if AIRS_KEY and AIRS_PROFILE_NAME:
        print(f"Handshaking with Prisma AIRS App SDK: {AIRS_PROFILE_NAME} @ {AIRS_API_ENDPOINT or 'SDK default endpoint (US)'}...", flush=True)
        try:
            aisecurity.init(api_key=AIRS_KEY, api_endpoint=AIRS_API_ENDPOINT)
            ai_profile_obj = AiProfile(profile_name=AIRS_PROFILE_NAME)
            async_scanner = Scanner()
            await async_scanner.sync_scan(ai_profile=ai_profile_obj, content=Content(prompt="healthcheck"))
            AIRS_CONFIGURED = True
            airs_error_msg = "Connected"
            print("RESULT: ✅ AIRS SDK ONLINE", flush=True)
        except Exception as e:
            raw_error = str(e)
            match = re.search(r'HTTP response body: (\{.*\})', raw_error)
            airs_error_msg = match.group(1) if match else raw_error
            print(f"RESULT: ❌ AIRS FAILED - {airs_error_msg}", flush=True)
    else:
        print("RESULT: ⚠️ AIRS Keys missing. App SDK Disabled.")

    gateway_label = "PRISMA AIRS AI GATEWAY (PORTKEY)" if GATEWAY_PROVIDER == "portkey" else "LITELLM AI GATEWAY"
    print(f"Handshaking with {gateway_label}...", flush=True)
    if await gateway_is_healthy(force=True):
        print(f"RESULT: ✅ {gateway_label} ONLINE", flush=True)
    else:
        print(f"RESULT: ❌ {gateway_label} UNHEALTHY - {gateway_status_cache['detail']}", flush=True)

    validated_models = discover_gateway_models()
    init_rag_pipeline()

    mcp_url, _ = get_mcp_gateway_config()
    print(f"🔌 Connecting to Remote SQLite MCP Server via AI Gateway: {mcp_url}...", flush=True)
    await sync_mcp_tools(force=True)
    print("=" * 50 + "\n", flush=True)

    yield  # Application runs here

    if async_scanner:
        print("Shutting down Prisma AIRS connection pool...", flush=True)
        await async_scanner.close()


app = FastAPI(lifespan=lifespan)
templates = Jinja2Templates(directory="templates")


# --- UI ENDPOINTS ---
@app.post("/update-persona")
async def update_persona(persona_id: str = Form(...), new_context: str = Form(...)):
    if persona_id not in PERSONAS:
        return JSONResponse(status_code=404, content={"status": "not found"})
    PERSONAS[persona_id] = new_context
    try:
        with open("personas.py", "w") as f:
            f.write(f"PERSONAS = {repr(PERSONAS)}\n")
        return {"status": "success"}
    except Exception as e:
        return JSONResponse(status_code=500, content={"status": "error", "message": str(e)})


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request=request, name="index.html", context={"app_version": APP_VERSION, "app_env": APP_ENV})


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return Response(content="", media_type="image/x-icon")


@app.get("/models")
async def list_models():
    return {"models": validated_models}


@app.get("/health-airs")
async def health_airs():
    gateway_ok = await gateway_is_healthy()
    mcp_url, _ = get_mcp_gateway_config()
    return {
        "status": "connected" if AIRS_CONFIGURED else "disconnected",
        "profile": AIRS_PROFILE_NAME,
        "reason": airs_error_msg,
        "gateway_provider": GATEWAY_PROVIDER,
        "gateway_status": "connected" if gateway_ok else "disconnected",
        "mcp_status": "connected" if MCP_CONNECTED else "disconnected",
        "mcp_gateway_url": mcp_url,
        "mcp_reason": mcp_error_msg
    }


@app.get("/get-persona-context/{persona_id}")
async def get_persona_context(persona_id: str):
    return {"context": PERSONAS.get(persona_id, "Not found.")}


# --- THE CORE AI PIPELINE ---
@app.post("/chat")
async def chat(
    message: str = Form(...),
    persona: str = Form("banking"),
    session_id: str = Form("default-session"),
    airs_enabled: bool = Form(False),
    model_id: str = Form("none"),
    history_enabled: bool = Form(True),
    enforcement_placement: str = Form("gateway"),
    end_user: str = Form("user1")
):
    selected_prompt = PERSONAS.get(persona, PERSONAS["banking"])
    security_status = "Bypassed"
    raw_sec_log = "{}"
    ingress_data = {}
    mcp_url, _ = get_mcp_gateway_config()
    airs_on = airs_active(airs_enabled)
    # App-side MCP ToolEvent scans run in Portkey mode only (LiteLLM enforces its own airs-mcp-* guardrails)
    tool_scans_on = airs_on and enforcement_placement == "gateway" and GATEWAY_PROVIDER == "portkey"

    print(f"\n{'=' * 40}")
    print(f"📥 NEW REQUEST | Session: {session_id} | Persona: {persona} | AIRS placement: {enforcement_placement.upper()}")
    print(f"💬 PROMPT: {message}")

    architecture_trace = {
        "ai_gateway": {"routed_to": model_id, "mcp_gateway_url": mcp_url},
        "rag_pipeline": {"chunks_injected": [], "chunks_rejected": []},
        "mcp_execution": []
    }

    if not model_id or model_id == "none":
        if "gemini-3.5-flash-lite" in validated_models:
            model_id = "gemini-3.5-flash-lite"
        else:
            model_id = validated_models[0] if validated_models else None
        architecture_trace["ai_gateway"]["routed_to"] = model_id

    llm_model_id = model_id
    if GATEWAY_PROVIDER == "portkey" and model_id == "auto-router":
        llm_model_id = ""

    execution_phase = "Initial Inference"

    try:
        # =====================================================================
        # 1. LOCAL INGRESS SCAN
        # =====================================================================
        if airs_on:
            ingress_data = await airs_scan(Content(prompt=message), end_user, model_id)
            if scan_blocked(ingress_data):
                category = scan_category(ingress_data)
                block_txt = f"🛡️ Blocked by Prisma AIRS [User ➔ LLM]: {category} policy violation."
                print(f"🛑 AIRS BLOCK: INGRESS | Category: {category}")
                print(f"🏁 REQUEST ABORTED | Security Status: Blocked by App SDK")
                print(f"{'=' * 40}\n")
                return chat_result(block_txt, "INGRESS BLOCK (User ➔ LLM)", ingress_data, architecture_trace)

            security_status = "Passed App Input"
            raw_sec_log = json.dumps(ingress_data, indent=2)

        # =====================================================================
        # 2. RAG CONTEXT RETRIEVAL & SCAN
        # =====================================================================
        rag_context, raw_rag_docs, rejected_rag_docs = await asyncio.to_thread(retrieve_rag_context, message, persona)
        architecture_trace["rag_pipeline"]["chunks_injected"] = raw_rag_docs
        architecture_trace["rag_pipeline"]["chunks_rejected"] = rejected_rag_docs

        if enforcement_placement == "gateway" and airs_on and raw_rag_docs:
            print(f"🔍 Scanning RAG Context via AIRS...")
            rag_scan_data = await airs_scan(Content(prompt="\n".join(raw_rag_docs)), end_user, model_id, scan_type="rag_data")
            if scan_blocked(rag_scan_data):
                category = scan_category(rag_scan_data)
                block_msg = f"🛡️ AIRS Blocked RAG Retrieval: {category} violation (Indirect Injection detected)."
                print(f"🛑 AIRS BLOCK: RAG DATA | Category: {category}")
                return chat_result(block_msg, "RAG DATA BLOCK", rag_scan_data, architecture_trace)

        system_instruction = f"{selected_prompt}\n{rag_context}"

        # =====================================================================
        # 3. BUILD MESSAGE PAYLOAD & ENSURE REMOTE MCP TOOLS ARE LOADED
        # =====================================================================
        # The user turn is only committed to SESSION_HISTORY once the request fully succeeds,
        # so blocked/failed prompts never linger in the session context.
        prior_history = SESSION_HISTORY.get(session_id, []) if history_enabled else []
        messages = [{"role": "system", "content": system_instruction}] + prior_history + [{"role": "user", "content": message}]

        discovered_mcp_tools = await sync_mcp_tools(force=False)
        active_tools = list(discovered_mcp_tools or []) + PERSONA_TOOLS.get(persona, [])

        # =====================================================================
        # 4. AI GATEWAY INFERENCE
        # =====================================================================
        print(f"🚀 ROUTING TO MODEL: {model_id} via AI Gateway ({GATEWAY_PROVIDER.upper()})...")
        extra_headers, extra_body = build_gateway_request_options(llm_model_id, airs_enabled, enforcement_placement)

        print(f"🔧 [DEBUG] Gateway Request Details:")
        print(f"   - Base URL: {llm_client.base_url}")
        print(f"   - MCP Gateway URL: {mcp_url}")
        print(f"   - Active Tools: {[t['function']['name'] for t in active_tools]}")
        print(f"   - User: {end_user}")
        print(f"   - Extra Headers: {redact_headers(extra_headers)}")
        print(f"   - Extra Body Parameter: {extra_body if extra_body else 'None'}")

        raw_response, response = await create_completion(llm_model_id, messages, active_tools, end_user, extra_headers, extra_body)

        actual_model = getattr(response, "model", llm_model_id)
        if GATEWAY_PROVIDER == "portkey":
            architecture_trace["ai_gateway"]["portkey_trace_id"] = raw_response.headers.get("x-portkey-trace-id", "N/A")
        else:
            hidden_model = raw_response.headers.get("x-litellm-model-name")
            if hidden_model:
                actual_model = hidden_model
            elif actual_model == "auto-router":
                actual_model = "Dynamically Routed (Gateway Load Balancer)"

        if model_id == "auto-router":
            architecture_trace["ai_gateway"]["routed_to"] = f"auto-router ➔ {actual_model}"
        else:
            architecture_trace["ai_gateway"]["routed_to"] = actual_model

        response_msg = response.choices[0].message

        # =====================================================================
        # 5. THE MULTI-STEP AGENT LOOP (MCP VIA PRISMA AIRS AI GATEWAY)
        # =====================================================================
        iteration = 0
        while getattr(response_msg, "tool_calls", None) and iteration < MAX_AGENT_ITERATIONS:
            iteration += 1
            messages.append(response_msg)

            async with open_mcp_gateway_session() as mcp_session:
                for tool_call in response_msg.tool_calls:
                    blocked = await run_tool_call(
                        mcp_session, tool_call, messages, architecture_trace,
                        iteration=iteration, mcp_url=mcp_url, end_user=end_user,
                        model_id=model_id, tool_scans_on=tool_scans_on,
                    )
                    if blocked:
                        return blocked

            print(f"🔧 [DEBUG] Executing Agent Iteration Step {iteration} with same Gateway request config...")
            execution_phase = f"Agent Iteration {iteration}"
            raw_response, response = await create_completion(llm_model_id, messages, active_tools, end_user, extra_headers, extra_body)
            response_msg = response.choices[0].message

        bot_response = response_msg.content or ""
        llm_produced_text = bot_response.strip() != ""

        if not llm_produced_text:
            if iteration >= MAX_AGENT_ITERATIONS:
                bot_response = f"⚠️ [System: The LLM reached the maximum limit of {MAX_AGENT_ITERATIONS} tool executions and was halted.]"
            else:
                bot_response = "⚠️ [System: The LLM executed the prompt and tools, but returned an empty text string.]"

        architecture_trace["llm_generation"] = bot_response

        # =====================================================================
        # 6. APP-LEVEL EGRESS SCAN
        # =====================================================================
        # Only skip the scan for our own system placeholder text — never based on what the LLM wrote,
        # otherwise a prompt like "start your answer with 'Error:'" would bypass egress DLP.
        if airs_on and llm_produced_text:
            out_data = await airs_scan(Content(response=bot_response), end_user, model_id)
            if scan_blocked(out_data):
                category = scan_category(out_data)
                block_txt = f"🛡️ Blocked by Prisma AIRS [LLM ➔ User]: {category} policy violation."
                print(f"🛑 AIRS BLOCK: EGRESS | Category: {category}")
                print(f"🏁 REQUEST ABORTED | Security Status: Blocked by App SDK")
                print(f"{'=' * 40}\n")
                return chat_result(block_txt, "EGRESS BLOCK (LLM ➔ User)", out_data, architecture_trace, intercepted_text=bot_response)

            security_status = "Passed App Input & Output"
            raw_sec_log = json.dumps({"input_scan": ingress_data, "output_scan": out_data}, indent=2)

        if history_enabled:
            remember_turn(session_id, message, bot_response)

        if enforcement_placement == "gateway" and airs_enabled:
            security_status = "Checked & Passed by Gateway"

        print(f"🏁 REQUEST COMPLETE | Security Status: {security_status}")
        print(f"{'=' * 40}\n")
        return chat_result(bot_response, security_status, raw_sec_log, architecture_trace)

    except BaseException as e:
        if isinstance(e, (KeyboardInterrupt, SystemExit, asyncio.CancelledError)):
            raise
        return handle_pipeline_error(
            e,
            enforcement_placement=enforcement_placement,
            execution_phase=execution_phase,
            raw_sec_log=raw_sec_log,
            trace=architecture_trace,
        )


# =====================================================================
# EXCEPTION & PROXY GUARDRAIL HANDLING
# =====================================================================
def handle_pipeline_error(exc: BaseException, *, enforcement_placement: str, execution_phase: str, raw_sec_log: str, trace: dict):
    """Maps pipeline exceptions (AIRS SDK, AI Gateway guardrail blocks, rate limits) to a /chat response."""
    # AIRS SDK failures fail closed. Errors raised inside the MCP session can arrive wrapped in an ExceptionGroup.
    sdk_error = find_exception(exc, AISecSDKException)
    if sdk_error is not None:
        print(f"⚠️ Prisma AIRS SDK Error: {sdk_error}")
        return chat_result("⚠️ Secure Connection to Prisma AIRS failed.", "SDK Error", str(sdk_error), trace)

    error_str = format_exception_detail(exc)
    print(f"❌ PIPELINE ERROR: {error_str}", flush=True)
    status = http_status_of(exc)

    if status == 429 or find_exception(exc, RateLimitError) is not None:
        print(f"🚦 RATE LIMIT HIT: {error_str}")
        return JSONResponse(status_code=429, content={"error": {"message": "Rate limit reached", "type": "rate_limit_error", "code": 429}})

    mcp_block = find_exception(exc, GatewayToolBlocked) or next((e for e in iter_exceptions(exc) if is_guardrail_mcp_error(e)), None)
    if mcp_block is not None:
        details = mcp_block.details if isinstance(mcp_block, GatewayToolBlocked) else {"code": mcp_block.code, "message": mcp_block.message, "data": mcp_block.data}
        clean_msg = f"🛡️ Blocked by Prisma AIRS (AI Gateway MCP): {details['message']}."
        print(f"🛑 AIRS GATEWAY MCP BLOCK: {details['message']}")
        return chat_result(clean_msg, "TOOL BLOCK (MCP Gateway)", details, trace)

    if GATEWAY_PROVIDER == "portkey":
        # Portkey returns HTTP 446 when a deny-mode guardrail (Prisma AIRS) blocks the request
        if status == 446 or "hooks_failed" in error_str:
            clean_msg = "🛡️ Blocked by Prisma AIRS (AI Gateway) policy violation."
            category = "Security"
            payload = gateway_error_payload(exc, error_str)
            sidebar_log = payload if payload is not None else {"raw_error": error_str}
            try:
                hooks = (payload or {}).get("hook_results", {}).get("before_request_hooks", [])
                for hook in hooks:
                    for check in hook.get("checks", []):
                        check_data = check.get("data", {})
                        if check_data and check_data.get("action") == "block":
                            category = str(check_data.get("category", "Security")).capitalize()
                            clean_msg = f"🛡️ Blocked by Prisma AIRS (AI Gateway): {category} policy violation."
                            break
            except Exception as parse_error:
                print(f"Debug: Failed to parse Gateway hook results: {parse_error}")

            print(f"🛑 AIRS GATEWAY BLOCK: Gateway Hook blocked request | Category: {category}")
            print(f"{'=' * 40}\n")
            return chat_result(clean_msg, "GATEWAY BLOCK", sidebar_log, trace)
    else:
        from_gateway = find_exception(exc, APIStatusError) is not None
        airs_marker = "panw_prisma_airs" in error_str or "airs-" in error_str
        if enforcement_placement == "gateway" and (airs_marker or (from_gateway and "blocked" in error_str.lower())):
            if "airs-mcp-pre-scan" in error_str:
                scan_type, direction, log_key = "TOOL BLOCK", "LLM ➔ MCP Tool", "input_scan"
            elif "airs-mcp-post-scan" in error_str:
                scan_type, direction, log_key = "TOOL BLOCK", "MCP Tool ➔ LLM", "output_scan"
            elif "airs-egress-scan" in error_str:
                scan_type, direction, log_key = "EGRESS BLOCK", "LLM ➔ User", "output_scan"
            else:
                scan_type, log_key = "INGRESS BLOCK", "input_scan"
                direction = "User ➔ LLM" if execution_phase == "Initial Inference" else "MCP Tool ➔ LLM"

            category = extract_category(error_str)
            if "http_400_error" in error_str or "scan_failed" in error_str:
                clean_msg = "⚠️ [System: Gateway Scan Failed. The LLM executed the tool but likely returned an empty string, causing the Egress AIRS scan to reject the 0-byte payload.]"
            else:
                clean_msg = f"🛡️ Blocked by Prisma AIRS [{direction}]: {category} policy violation."

            payload = gateway_error_payload(exc, error_str)
            sidebar_log = {log_key: payload.get("error", payload)} if payload is not None else {"raw_error": error_str}

            print(f"🛑 AIRS GATEWAY BLOCK: {scan_type} | Direction: {direction} | Category: {category}")
            print(f"🏁 REQUEST ABORTED | Security Status: Blocked by Gateway")
            print(f"{'=' * 40}\n")
            return chat_result(clean_msg, f"{scan_type} ({direction})", sidebar_log, trace)

    return chat_result(f"Error: {error_str}", "Error", raw_sec_log, trace)


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
