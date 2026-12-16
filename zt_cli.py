#!/usr/bin/env python3
import json, os, sys, urllib.error, urllib.request

DEFAULT_URL = os.getenv("ZT_GUARD_URL", "[http://127.0.0.1:8099](http://127.0.0.1:8099)")

LOGO = """\033[91m
  ███████╗████████╗   ███╗   ███╗ ██████╗██████╗      ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗ 
  ╚══███╔╝╚══██╔══╝   ████╗ ████║██╔════╝██╔══██╗    ██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗
    ███╔╝    ██║      ██╔████╔██║██║     ██████╔╝    ██║  ███╗██║   ██║███████║██████╔╝██║  ██║
   ███╔╝     ██║      ██║╚██╔╝██║██║     ██╔═══╝     ██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║
  ███████╗   ██║      ██║ ╚═╝ ██║╚██████╗██║         ╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝
  ╚══════╝   ╚═╝      ╚═╝     ╚═╝ ╚═════╝╚═╝          ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ 
\033[0m  \033[1mMCP ZERO-TRUST GUARD CLI v2.7\033[0m :: \033[90m"Zero Trust. Always Verify."\033[0m
  Endpoint ativo: \033[96m{url}\033[0m
  Comandos: cole uma CVE (1 linha) para análise completa, cole JSON-RPC ({{...}}) para auditar MCP,
            ou digite \033[93m/url <nova_url>\033[0m | \033[93m/sair\033[0m
"""

def post_json(base_url: str, path: str, payload: dict) -> dict:
    headers = {"Content-Type": "application/json"}
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if api_key:
        headers["X-Api-Key"] = api_key
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            if not raw:
                raise RuntimeError("Resposta vazia (outro serviço pode estar a ocupar esta porta).")
            return json.loads(raw)
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")[:160]
        raise RuntimeError(f"HTTP {e.code}: {detail}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"Servidor inacessível ({e.reason}). Verifique se o uvicorn está a rodar em {base_url}.")

def print_cve_report(res: dict):
    print(f"\n\033[90m[{res.get('timestamp')}] Motor: {res.get('engine_used')} | Latência: {res.get('latency_ms')} ms\033[0m")
    print(f"\033[91m▶ {res.get('cve_identifier')}\033[0m  \033[93m({res.get('severity_and_cwe')})\033[0m")
    print(f"\n\033[1m1. O QUE É:\033[0m\n{res.get('what_it_is')}")
    print(f"\n\033[1m2. COMO FUNCIONA (SOURCE → SINK):\033[0m\n{res.get('how_it_works')}")
    print(f"\n\033[96m3. COMO VERIFICAR SE ESTÁ VULNERÁVEL:\033[0m\n{res.get('how_to_verify')}")
    print(f"\n\033[92m4. COMO SE PROTEGER & REMEDIAÇÃO:\033[0m\n{res.get('how_to_protect')}\n" + "-" * 78)

def print_mcp_verdict(res: dict):
    color = "\033[91m" if res.get("decision") == "BLOCK" else "\033[92m"
    cve = res.get("cve_analysis") or {}
    print(f"\n\033[90m[{res.get('timestamp')}] Latência: {res.get('latency_ms')} ms | Camada: {res.get('inspection_layer')}\033[0m")
    print(f"{color}▶ DECISÃO: {res.get('decision')}\033[0m | Ferramenta: \033[1m{res.get('extracted_tool')}\033[0m | Risco: {res.get('risk_score')}/100")
    print(f"  Categoria: {res.get('threat_category')} | {cve.get('cwe_id')}")
    print(f"  Diagnóstico: {res.get('reason')}")
    print(f"  Como funciona: {cve.get('how_it_works')}")
    print(f"  Remediação: {cve.get('remediation_steps')}\n" + "-" * 78)

def main():
    url = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1].startswith("http") else DEFAULT_URL
    print(LOGO.format(url=url))
    while True:
        try:
            text = input("\033[91mzt-guard>\033[0m ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nEncerrando agente.")
            break
        if not text:
            continue
        if text in ("/sair", "/exit", "exit", "quit"):
            break
        if text.startswith("/url "):
            url = text.split(" ", 1)[1].strip()
            print(f"\033[92mEndpoint atualizado para:\033[0m {url}")
            continue
        try:
            if text.startswith("{"):
                print_mcp_verdict(post_json(url, "/v1/mcp/inspect", {"raw_mcp_payload": text}))
            else:
                print_cve_report(post_json(url, "/v1/cve/analyze", {"cve_input": text}))
        except Exception as e:
            print(f"\033[91m[ERRO]\033[0m {e}")

if __name__ == "__main__":
    main()
