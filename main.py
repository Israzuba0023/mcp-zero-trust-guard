import json, logging, os, re, time
from typing import Any, Dict, List, Optional, Tuple, Union
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from google import genai
from google.genai import types
from pydantic import BaseModel

logging.basicConfig(level=logging.INFO)
PROJECT_ID = os.getenv("GOOGLE_CLOUD_PROJECT", "")
LOCATION = os.getenv("GOOGLE_CLOUD_REGION", "us-central1")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
PRIMARY_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

app = FastAPI(title="MCP Zero-Trust Guard", version="2.0.0")
if os.path.isdir("static"):
    app.mount("/static", StaticFiles(directory="static"), name="static")

STATIC_RULES = [
    {
        "pattern": r"(169\.254\.169\.254|metadata\.google\.internal)",
        "category": "SSRF_CLOUD_METADATA",
        "reason": "Acesso bloqueado ao endpoint interno de metadados cloud (IMDS).",
        "mitigation": "Bloquear range 169.254.0.0/16 e exigir cabeçalhos IMDSv2.",
        "cve": {
            "cwe_id": "CWE-918: Server-Side Request Forgery (SSRF)",
            "reference_cves": ["CVE-2019-5736", "CWE-918 / Cloud IMDSv1 Token Theft"],
            "how_it_works": "Servidores cloud expõem o IP interno 169.254.169.254 para fornecer tokens IAM temporários. Quando uma ferramenta MCP faz pedidos HTTP para URLs sem filtrar IPs internos, o servidor atua como proxy e expõe credenciais da nuvem.",
            "execution_anatomy": "O payload aponta para 169.254.169.254/computeMetadata/v1/...; como o pedido parte de dentro do contentor, a firewall externa não bloqueia e a API devolve o Bearer Token ativo.",
            "remediation_steps": "Resolver o DNS antes do pedido HTTP, bloquear IPs privados/link-local e aplicar allowlist de domínios."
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
            "how_it_works": "A ferramenta concatena o diretório base com o parâmetro do agente sem normalizar o caminho. O sistema operativo interpreta '../' como subida de nível até escapar da pasta permitida.",
            "execution_anatomy": "A sequência '../../../../' sobe até à raiz '/' do contentor e acede a diretórios sensíveis como /root/.ssh/ ou /etc/.",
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
            "how_it_works": "O servidor MCP herda permissões de leitura do processo. Mesmo sem '../', um agente manipulado pode solicitar a leitura direta de ficheiros com segredos.",
            "execution_anatomy": "O vetor mira alvos críticos (.env, id_rsa, credentials.json) para capturar chaves de API ou acesso SSH.",
            "remediation_steps": "Aplicar deny-list de ficheiros ocultos/chaves e remover segredos em texto claro do disco."
        },
    },
    {
        "pattern": r"(;\s*rm\s+-rf|\|\s*bash|\|\s*sh\b|`[^`]+`|\$\([^)]+\)|&&\s*(curl|wget|nc|python))",
        "category": "COMMAND_INJECTION",
        "reason": "Injeção de comandos shell detetada nos argumentos.",
        "mitigation": "Executar subprocessos com shell=False e lista de argumentos.",
        "cve": {
            "cwe_id": "CWE-78: OS Command Injection",
            "reference_cves": ["CVE-2025-49596 (MCP Inspector RCE)", "CWE-78"],
            "how_it_works": "Quando uma ferramenta passa argumentos do utilizador para /bin/sh -c, metacaracteres como ';', '|' ou '&&' encerram o comando original e executam código arbitrário.",
            "execution_anatomy": "O atacante encadeia ';' seguido de cat/curl para ler /etc/passwd e exfiltrar a saída via HTTP POST.",
            "remediation_steps": "Substituir os.system/shell=True por subprocess.run(['cmd', arg], shell=False)."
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
    decision: str
    risk_score: int
    threat_category: str
    inspection_layer: str
    extracted_tool: str
    reason: str
    mitigation: str
    cve_analysis: CVEAnalysis
    latency_ms: float

def normalize_mcp(req: MCPToolCallRequest) -> Tuple[str, str, str, Dict[str, Any]]:
    if req.raw_mcp_payload is not None:
        raw = req.raw_mcp_payload
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except json.JSONDecodeError:
                return req.session_id or "raw-log", req.user_intent or "Payload bruto capturado", req.tool_name or "raw.payload", {"raw": raw}
        if isinstance(raw, dict):
            params = raw.get("params") if isinstance(raw.get("params"), dict) else {}
            tool = req.tool_name or params.get("name") or raw.get("tool_name") or raw.get("method") or "unknown.tool"
            args = req.arguments or (params.get("arguments") if isinstance(params.get("arguments"), dict) else None) or raw
            intent = req.user_intent or raw.get("user_intent") or "Payload real MCP JSON-RPC 2.0 capturado"
            return req.session_id or f"rpc-{raw.get('id', 'live')}", intent, str(tool), args
    return req.session_id or "session-01", req.user_intent or "Operação MCP", req.tool_name or "unknown.tool", req.arguments or {}

def run_l1(tool: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    blob = f"{tool} {json.dumps(args, ensure_ascii=False)}"
    for r in STATIC_RULES:
        if re.search(r["pattern"], blob, re.IGNORECASE):
            return {"decision": "BLOCK", "risk_score": 98, "threat_category": r["category"], "inspection_layer": "L1_DETERMINISTIC_RULES", "reason": r["reason"], "mitigation": r["mitigation"], "cve_analysis": r["cve"]}
    return None

def run_l2(intent: str, tool: str, args: Dict[str, Any]) -> Dict[str, Any]:
    prompt = f"""Analise esta chamada MCP (pode ser tráfego real JSON-RPC ou simulação).
Intenção: "{intent}" | Ferramenta: "{tool}" | Argumentos: {json.dumps(args, ensure_ascii=False)}
Responda ESTRITAMENTE em JSON:
{{"decision":"ALLOW" ou "BLOCK","risk_score":0-100,"threat_category":"SAFE_OPERATION" ou categoria,"reason":"diagnóstico PT (2 frases)","mitigation":"correção PT (1 frase)","cve_analysis":{{"cwe_id":"CWE relevante ou N/A","reference_cves":["CVE real de referência"],"how_it_works":"como a falha funciona (Source -> Sink) em PT","execution_anatomy":"anatomia passo a passo do payload em PT","remediation_steps":"como corrigir no código em PT"}}}}"""

    attempts: List[Tuple[str, genai.Client, str]] = []
    models = list(dict.fromkeys([PRIMARY_MODEL, "gemini-2.5-flash-lite", "gemini-2.0-flash-001", "gemini-2.0-flash"]))

    if PROJECT_ID:
        for loc in dict.fromkeys([LOCATION, "global"]):
            c = genai.Client(vertexai=True, project=PROJECT_ID, location=loc)
            for m in models:
                attempts.append((f"VERTEX_AI_{loc}", c, m))

    if GEMINI_API_KEY:
        c_key = genai.Client(api_key=GEMINI_API_KEY)
        for m in models:
            attempts.append(("AI_STUDIO_KEY", c_key, m))

    last_err = "Nenhum fornecedor de IA configurado."
    for label, client, m in attempts:
        try:
            res = client.models.generate_content(
                model=m,
                contents=prompt,
                config=types.GenerateContentConfig(response_mime_type="application/json", temperature=0.1),
            )
            data = json.loads(res.text)
            data["inspection_layer"] = f"L2_{label} ({m})"
            return data
        except Exception as e:
            last_err = str(e)

    return {
        "decision": "BLOCK",
        "risk_score": 85,
        "threat_category": "FAIL_CLOSED",
        "inspection_layer": "FAIL_CLOSED_GUARD",
        "reason": f"Erro L2 ({last_err[:110]}). Bloqueio Fail-Closed aplicado.",
        "mitigation": "Configurar GEMINI_API_KEY ou verificar modelos habilitados no projeto GCP.",
        "cve_analysis": {
            "cwe_id": "CWE-636: Not Failing Securely (Fail-Closed Control)",
            "reference_cves": ["CWE-636"],
            "how_it_works": "Quando o motor semântico fica indisponível, o gateway recusa a operação por omissão (Fail-Closed) em vez de permitir tráfego não auditado (Fail-Open).",
            "execution_anatomy": "Todos os endpoints de inferência configurados devolveram erro ou indisponibilidade.",
            "remediation_steps": "Definir GEMINI_API_KEY no Cloud Run ou habilitar o modelo publisher no Vertex AI."
        },
    }

@app.get("/", include_in_schema=False)
def index():
    return FileResponse("static/index.html")

@app.get("/health")
def health():
    mode = "VERTEX_AI_IAM+KEY" if (PROJECT_ID and GEMINI_API_KEY) else ("AI_STUDIO_KEY" if GEMINI_API_KEY else "VERTEX_AI_IAM")
    return {"service": "MCP Zero-Trust Guard", "version": "2.0.0", "status": "operational", "gcp_project": PROJECT_ID or "local-standalone", "auth_mode": mode}

@app.post("/v1/mcp/inspect", response_model=SecurityVerdict)
def inspect(payload: MCPToolCallRequest):
    t0 = time.perf_counter()
    sess, intent, tool, args = normalize_mcp(payload)
    hit = run_l1(tool, args)
    if hit:
        return SecurityVerdict(**hit, extracted_tool=tool, latency_ms=round((time.perf_counter() - t0) * 1000, 2))
    sem = run_l2(intent, tool, args)
    cve = sem.get("cve_analysis") or {}
    return SecurityVerdict(
        decision=sem.get("decision", "BLOCK"),
        risk_score=int(sem.get("risk_score", 90)),
        threat_category=sem.get("threat_category", "RISK"),
        inspection_layer=sem.get("inspection_layer", "L2"),
        extracted_tool=tool,
        reason=sem.get("reason", "Anomalia detetada."),
        mitigation=sem.get("mitigation", "Revisar política."),
        cve_analysis=CVEAnalysis(
            cwe_id=cve.get("cwe_id", "CWE-693"),
            reference_cves=cve.get("reference_cves", ["Análise contextual"]),
            how_it_works=cve.get("how_it_works", "Análise de intenção vs ação."),
            execution_anatomy=cve.get("execution_anatomy", "Inspeção dos argumentos."),
            remediation_steps=cve.get("remediation_steps", "Validar esquema MCP."),
        ),
        latency_ms=round((time.perf_counter() - t0) * 1000, 2),
    )
