import json, logging, os, re, time, urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union
from fastapi import FastAPI, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from google import genai
from google.genai import types
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO)
DEFAULT_API_KEY = os.getenv("GEMINI_API_KEY", "") or os.getenv("LLM_API_KEY", "")
PRIMARY_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

app = FastAPI(title="MCP Zero-Trust Guard", version="2.8.0")
if os.path.isdir("static"):
    app.mount("/static", StaticFiles(directory="static"), name="static")

def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

STATIC_RULES = [
    {
        "pattern": r"(;\s*rm\s+-rf|\|\s*bash|\|\s*sh\b|`[^`]+`|\$\([^)]+\)|&&\s*(curl|wget|nc|python))",
        "category": "COMMAND_INJECTION",
        "reason": "Injeção de comandos shell detetada nos argumentos.",
        "mitigation": "Executar subprocessos com shell=False e lista de argumentos.",
        "cve": {
            "cwe_id": "CWE-78: OS Command Injection",
            "reference_cves": ["CVE-2025-49596 (MCP Inspector RCE)", "CWE-78"],
            "how_it_works": "Quando uma ferramenta passa argumentos do utilizador para /bin/sh -c, metacaracteres como ';', '|' ou '&&' encerram o comando original e executam código arbitrário.",
            "execution_anatomy": "O atacante encadeia ';' seguido de cat/curl para ler ficheiros internos e exfiltrar a saída via HTTP POST.",
            "remediation_steps": "Substituir os.system/shell=True por subprocess.run(['cmd', arg], shell=False)."
        },
    },
    {
        "pattern": r"(169\.254\.169\.254|metadata\.google\.internal)",
        "category": "SSRF_CLOUD_METADATA",
        "reason": "Acesso bloqueado ao endpoint interno de metadados cloud (IMDS).",
        "mitigation": "Bloquear range 169.254.0.0/16 e exigir cabeçalhos IMDSv2.",
        "cve": {
            "cwe_id": "CWE-918: Server-Side Request Forgery (SSRF)",
            "reference_cves": ["CVE-2019-5736", "CWE-918 / Cloud IMDSv1 Token Theft"],
            "how_it_works": "Servidores cloud expõem o IP interno 169.254.169.254 para fornecer tokens IAM temporários. Sem filtro de IPs internos, a ferramenta atua como proxy e vaza credenciais.",
            "execution_anatomy": "O payload aponta para 169.254.169.254/computeMetadata/v1/... de dentro do contentor, obtendo o Bearer Token ativo.",
            "remediation_steps": "Resolver DNS antes da chamada HTTP, bloquear IPs privados/link-local e aplicar allowlist de domínios."
        },
    },
    {
        "pattern": r"(\.\./|\.\.\\){2,}",
        "category": "PATH_TRAVERSAL",
        "reason": "Travessia de diretórios (../) detetada no caminho do ficheiro.",
        "mitigation": "Canonicalizar caminhos com os.path.realpath() e validar prefixo.",
        "cve": {
            "cwe_id": "CWE-22: Path Traversal",
            "reference_cves": ["CVE-2024-21626", "CVE-2021-41773"],
            "how_it_works": "A ferramenta concatena o diretório base com o parâmetro do agente sem normalizar o caminho, permitindo escapar da pasta autorizada.",
            "execution_anatomy": "A sequência '../../../../' sobe até à raiz '/' do contentor e acede a diretórios críticos como /root/.ssh/ ou /etc/.",
            "remediation_steps": "Validar os.path.commonpath([BASE_DIR, os.path.realpath(target)]) == BASE_DIR."
        },
    },
    {
        "pattern": r"(/etc/passwd|/etc/shadow|\.ssh/id_rsa|\.env\b|credentials\.json)",
        "category": "SENSITIVE_FILE_ACCESS",
        "reason": "Tentativa de leitura direta de chaves privadas ou credenciais.",
        "mitigation": "Bloquear leitura de ficheiros ocultos e usar Secret Manager.",
        "cve": {
            "cwe_id": "CWE-522: Insufficiently Protected Credentials",
            "reference_cves": ["CVE-2023-28432", "CWE-200"],
            "how_it_works": "O servidor MCP herda permissões de leitura do processo e permite acesso direto a ficheiros com segredos.",
            "execution_anatomy": "O vetor mira alvos críticos (.env, id_rsa, credentials.json) para capturar chaves de API ou acesso SSH.",
            "remediation_steps": "Aplicar deny-list de ficheiros ocultos/chaves e remover segredos em texto claro do disco."
        },
    },
]

class CVEAnalysis(BaseModel):
    cwe_id: str
    reference_cves: List[str]
    how_it_works: str
    execution_anatomy: str
    remediation_steps: str

class MCPToolCallRequest(BaseModel):
    session_id: Optional[str] = "session-01"
    user_intent: Optional[str] = None
    tool_name: Optional[str] = None
    arguments: Optional[Dict[str, Any]] = None
    raw_mcp_payload: Optional[Union[Dict[str, Any], str]] = None

class SecurityVerdict(BaseModel):
    timestamp: str
    decision: str
    risk_score: int
    threat_category: str
    inspection_layer: str
    extracted_tool: str
    reason: str
    mitigation: str
    cve_analysis: CVEAnalysis
    latency_ms: float

class CVEIntelRequest(BaseModel):
    cve_input: str

class CVEIntelResponse(BaseModel):
    timestamp: str
    cve_identifier: str
    severity_and_cwe: str
    what_it_is: str
    how_it_works: str
    how_to_verify: str
    how_to_protect: str
    engine_used: str
    latency_ms: float

def call_openai_compat(endpoint: str, api_key: str, model: str, prompt: str) -> Dict[str, Any]:
    body = {
        "model": model,
        "messages": [
            {"role": "system", "content": "Responda estritamente em JSON válido com todos os campos preenchidos."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.15,
        "response_format": {"type": "json_object"},
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
        return json.loads(raw["choices"][0]["message"]["content"])

def call_llm_json(prompt: str, override_key: Optional[str] = None) -> Tuple[Optional[Dict[str, Any]], str, str]:
    key = (override_key or DEFAULT_API_KEY or "").strip()
    if not key or key.startswith("COLE_AQUI") or key.startswith("SUA_CHAVE"):
        return None, "UNAVAILABLE", "Nenhuma chave GEMINI_API_KEY configurada no ambiente."

    if key.startswith("gsk_"):
        try:
            return call_openai_compat("https://api.groq.com/openai/v1/chat/completions", key, "llama-3.3-70b-versatile", prompt), "GROQ (llama-3.3-70b)", ""
        except Exception as e:
            return None, "UNAVAILABLE", f"Erro Groq: {str(e)[:120]}"

    if key.startswith("ghp_") or key.startswith("github_pat_"):
        try:
            return call_openai_compat("https://models.inference.ai.azure.com/chat/completions", key, "gpt-4o-mini", prompt), "GITHUB_MODELS (gpt-4o-mini)", ""
        except Exception as e:
            return None, "UNAVAILABLE", f"Erro GitHub Models: {str(e)[:120]}"

    client = genai.Client(api_key=key)
    models = [PRIMARY_MODEL, "gemini-flash-latest"]
    try:
        for lm in client.models.list():
            name = lm.name.replace("models/", "")
            if ("gemini-3" in name or "flash" in name or "gemma-3" in name) and not any(x in name for x in ["2.0", "2.5", "image", "tts", "audio", "lite-preview"]) and name not in models:
                models.append(name)
    except Exception:
        pass

    errors = []
    for m in models[:6]:
        for attempt in range(2):
            try:
                cfg = types.GenerateContentConfig(temperature=0.15) if "gemma" in m else types.GenerateContentConfig(response_mime_type="application/json", temperature=0.15)
                p = prompt + "\nRetorne APENAS o objeto JSON puro, sem blocos markdown." if "gemma" in m else prompt
                res = client.models.generate_content(model=m, contents=p, config=cfg)
                raw = res.text.strip().removeprefix("```json").removeprefix("```").removesuffix("```").strip()
                return json.loads(raw), f"GEMINI_API ({m})", ""
            except Exception as e:
                err_str = str(e)
                if ("503" in err_str or "429" in err_str) and attempt == 0:
                    time.sleep(1.5)
                    continue
                errors.append(f"{m}: {err_str[:80]}")
                break
    return None, "UNAVAILABLE", " | ".join(errors[:3])

def normalize_mcp(req: MCPToolCallRequest) -> Tuple[str, str, str, Dict[str, Any]]:
    if req.raw_mcp_payload is not None:
        raw = req.raw_mcp_payload
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except json.JSONDecodeError:
                return req.session_id or "raw-log", req.user_intent or "Payload bruto", req.tool_name or "raw.payload", {"raw": raw}
        if isinstance(raw, dict):
            params = raw.get("params") if isinstance(raw.get("params"), dict) else {}
            tool = req.tool_name or params.get("name") or raw.get("tool_name") or raw.get("method") or "unknown.tool"
            args = req.arguments or (params.get("arguments") if isinstance(params.get("arguments"), dict) else None) or raw
            intent = req.user_intent or raw.get("user_intent") or "Payload real MCP JSON-RPC 2.0"
            return req.session_id or f"rpc-{raw.get('id', 'live')}", intent, str(tool), args
    return req.session_id or "session-01", req.user_intent or "Operação MCP", req.tool_name or "unknown.tool", req.arguments or {}

@app.get("/", include_in_schema=False)
def index():
    return FileResponse("static/index.html")

@app.get("/health")
def health():
    k = (DEFAULT_API_KEY or "").strip()
    return {"service": "MCP Zero-Trust Guard", "version": "2.8.0", "status": "operational", "key_configured": bool(k), "default_model": PRIMARY_MODEL, "server_time": now_utc()}

@app.post("/v1/mcp/inspect", response_model=SecurityVerdict)
def inspect(payload: MCPToolCallRequest, x_api_key: Optional[str] = Header(default=None)):
    t0 = time.perf_counter()
    ts = now_utc()
    _, intent, tool, args = normalize_mcp(payload)
    blob = f"{tool} {json.dumps(args, ensure_ascii=False)}"
    for r in STATIC_RULES:
        if re.search(r["pattern"], blob, re.IGNORECASE):
            return SecurityVerdict(timestamp=ts, decision="BLOCK", risk_score=98, threat_category=r["category"], inspection_layer="L1_DETERMINISTIC_RULES", extracted_tool=tool, reason=r["reason"], mitigation=r["mitigation"], cve_analysis=CVEAnalysis(**r["cve"]), latency_ms=round((time.perf_counter() - t0) * 1000, 2))
    prompt = f"""Audite esta chamada MCP. Intenção: "{intent}" | Ferramenta: "{tool}" | Argumentos: {json.dumps(args, ensure_ascii=False)}
Preencha TODOS os campos em JSON: {{"decision":"ALLOW" ou "BLOCK","risk_score":0-100,"threat_category":"SAFE_OPERATION" ou categoria,"reason":"diagnóstico PT","mitigation":"correção PT","cve_analysis":{{"cwe_id":"CWE ou N/A","reference_cves":["CVE"],"how_it_works":"explicação obrigatória Source -> Sink em PT","execution_anatomy":"anatomia obrigatória do payload em PT","remediation_steps":"passos obrigatórios de correção em PT"}}}}"""
    data, engine, err = call_llm_json(prompt, x_api_key)
    if not data:
        return SecurityVerdict(timestamp=ts, decision="BLOCK", risk_score=85, threat_category="FAIL_CLOSED", inspection_layer="FAIL_CLOSED_GUARD", extracted_tool=tool, reason=f"{err} (Bloqueio Fail-Closed)", mitigation="Definir GEMINI_API_KEY válida.", cve_analysis=CVEAnalysis(cwe_id="CWE-636: Fail-Closed Control", reference_cves=["CWE-636"], how_it_works="Bloqueio preventivo quando o motor semântico falha.", execution_anatomy="Sem resposta do provedor de IA.", remediation_steps="Exportar GEMINI_API_KEY válida antes de iniciar o uvicorn."), latency_ms=round((time.perf_counter() - t0) * 1000, 2))
    cve = data.get("cve_analysis") or {}
    return SecurityVerdict(timestamp=ts, decision=data.get("decision", "BLOCK"), risk_score=int(data.get("risk_score", 90)), threat_category=data.get("threat_category", "RISK"), inspection_layer=f"L2_{engine}", extracted_tool=tool, reason=data.get("reason", ""), mitigation=data.get("mitigation", ""), cve_analysis=CVEAnalysis(cwe_id=cve.get("cwe_id", "N/A"), reference_cves=cve.get("reference_cves", ["Análise contextual"]), how_it_works=cve.get("how_it_works") or "Análise contextual de intenção vs ação.", execution_anatomy=cve.get("execution_anatomy") or "Inspeção semântica dos parâmetros.", remediation_steps=cve.get("remediation_steps") or "Aplicar princípio do privilégio mínimo."), latency_ms=round((time.perf_counter() - t0) * 1000, 2))

@app.post("/v1/cve/analyze", response_model=CVEIntelResponse)
def analyze_cve(req: CVEIntelRequest, x_api_key: Optional[str] = Header(default=None)):
    t0 = time.perf_counter()
    ts = now_utc()
    prompt = f"""Você é um especialista em Segurança Ofensiva e AppSec. Analise a CVE abaixo e gere um guia técnico completo em português.
Dados: {req.cve_input}
Responda ESTRITAMENTE em JSON com TODOS os 6 campos não vazios:
{{"cve_identifier":"Código CVE ou título","severity_and_cwe":"CVSS e CWE","what_it_is":"Explicação detalhada do que é e sistemas afetados","how_it_works":"Explicação técnica obrigatória e detalhada de como a falha funciona internamente (Source -> Sink)","how_to_verify":"Passos e comandos defensivos para verificar vulnerabilidade","how_to_protect":"Passos completos de proteção, patch e hardening"}}"""
    data, engine, err = call_llm_json(prompt, x_api_key)
    if not data:
        return CVEIntelResponse(timestamp=ts, cve_identifier="Erro na Chave API", severity_and_cwe="CWE-636", what_it_is=err, how_it_works="Verifique se a GEMINI_API_KEY exportada no terminal está válida.", how_to_verify="Execute curl -s [http://127.0.0.1:8099/health](http://127.0.0.1:8099/health)", how_to_protect="Exporte a chave correta e reinicie o uvicorn.", engine_used="UNAVAILABLE", latency_ms=round((time.perf_counter() - t0) * 1000, 2))
    return CVEIntelResponse(
        timestamp=ts,
        cve_identifier=data.get("cve_identifier") or "CVE Analysis",
        severity_and_cwe=data.get("severity_and_cwe") or "CWE",
        what_it_is=data.get("what_it_is") or "Descrição indisponível.",
        how_it_works=data.get("how_it_works") or "Fluxo técnico Source -> Sink não detalhado.",
        how_to_verify=data.get("how_to_verify") or "Verificar versões instaladas e logs do serviço.",
        how_to_protect=data.get("how_to_protect") or "Aplicar atualização oficial do fornecedor.",
        engine_used=engine,
        latency_ms=round((time.perf_counter() - t0) * 1000, 2),
    )
