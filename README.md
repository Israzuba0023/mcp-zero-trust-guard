```text
  __  __  ____ ____    _____                 _____               _      ____                     _ 
 |  \/  |/ ___|  _ \  |__  /___ _ __ ___    |_   _| __ _   _ ___| |_   / ___|_   _  __ _ _ __ __| |
 | |\/| | |   | |_) |   / // _ \ '__/ _ \     | || '__| | | / __| __| | |  _| | | |/ _` | '__/ _` |
 | |  | | |___|  __/   / /|  __/ | | (_) |    | || |  | |_| \__ \ |_  | |_| | |_| | (_| | | | (_| |
 |_|  |_|\____|_|     /____\___|_|  \___/     |_||_|   \__,_|___/\__|  \____|\__,_|\__,_|_|  \__,_|

  [ MCP ZERO-TRUST GUARD v2.0 ] :: Semantic Firewall & CVE Intelligence Engine for AI Agents
  :: Motto: "Zero Trust. Always Verify." | FastAPI + Google Cloud Run & Vertex AI / Gemini
```

# MCP Zero-Trust Guard

Gateway de auditoria em tempo real, firewall semântico e motor educativo de análise **CVE / CWE** para chamadas de ferramentas baseadas no **Model Context Protocol (MCP)**. Aceita tanto simulações quanto **payloads reais JSON-RPC 2.0** capturados de clientes MCP (*Claude Desktop*, *Cursor*, *Cline* e *MCP Inspector*).

## Camadas de Inspeção & Inteligência CVE

- **Camada L1 (`L1_DETERMINISTIC_RULES` — < 1 ms):** Bloqueio imediato contra SSRF (`169.254.169.254`), Path Traversal (`../`), leitura de credenciais (`.ssh/id_rsa`, `.env`, `/etc/passwd`) e OS Command Injection.
- **Camada L2 (`L2_VERTEX_AI` / `L2_AI_STUDIO_KEY`):** Avaliação contextual via **Gemini** que confronta a intenção original do utilizador com os argumentos JSON da ferramenta, operando sob política **Fail-Closed**.
- **Explicação Técnica CVE / CWE:** Mapeia cada incidente para CWE/CVEs reais e explica como a vulnerabilidade funciona (**Source → Sink**), a anatomia do payload e os passos de remediação.

## Como Executar na Sua Máquina (Passo a Passo)

### 1. Clonar o repositório e criar o ambiente virtual
```bash
git clone [https://github.com/Israzuba0023/mcp-zero-trust-guard.git](https://github.com/Israzuba0023/mcp-zero-trust-guard.git)
cd mcp-zero-trust-guard

# Linux / macOS:
python3 -m venv .venv && source .venv/bin/activate

# Windows (PowerShell):
# python -m venv .venv; .\.venv\Scripts\Activate.ps1

pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Configurar Chave de IA (Escolha 1 Opção)
```bash
# Opção A — Modo Local com Google AI Studio (chave gratuita):
export GEMINI_API_KEY="sua_chave_aqui"

# Opção B — Modo Google Cloud Vertex AI (IAM):
export GOOGLE_CLOUD_PROJECT="id-do-seu-projeto-gcp"
export GOOGLE_CLOUD_REGION="us-central1"
```

### 3. Iniciar o Servidor Localmente
```bash
uvicorn main:app --host 0.0.0.0 --port 8080 --reload
```
Acesse **`http://localhost:8080`** no navegador (ou **`http://localhost:8080/docs`** para a API Swagger).

## Testar Dados Reais (JSON-RPC 2.0) via Terminal
```bash
curl -s -X POST "http://localhost:8080/v1/mcp/inspect" \
  -H "Content-Type: application/json" \
  -d '{"raw_mcp_payload":{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"http.fetch","arguments":{"url":"[http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token](http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token)"}}}}' | python3 -m json.tool
```

## Deploy no Google Cloud Run
```bash
gcloud run deploy mcp-zero-trust-guard --source . --region us-central1 --platform managed --allow-unauthenticated --set-env-vars "GOOGLE_CLOUD_PROJECT=$GOOGLE_CLOUD_PROJECT,GOOGLE_CLOUD_REGION=us-central1"
```

## Autor
**Israel Cassute (Zuba)** | *Segurança Digital & AI* — **ERR00723** | **Cassute International Group**
