# MCP Zero-Trust Guard

**Zero Trust. Always Verify.**

Gateway de auditoria e firewall semântico em tempo real para chamadas de ferramentas **Model Context Protocol (MCP)**, desenvolvido no **Google DevFest Live** sobre **Google Cloud Run** e **Vertex AI (Gemini)**.

## Arquitetura em Duas Camadas

1. **Camada L1 (`L1_DETERMINISTIC_RULES` — < 1 ms):** Bloqueio imediato via regex contra SSRF (`169.254.169.254`), Path Traversal (`../`), leitura de credenciais (`.ssh/id_rsa`, `.env`) e Command Injection.
2. **Camada L2 (`L2_VERTEX_AI` — Gemini):** Inspeção contextual via IAM que confronta a intenção do utilizador com os argumentos JSON da ferramenta MCP, operando em política **Fail-Closed**.

## Stack & Deploy

- **Stack:** Python 3.12, FastAPI, Google GenAI SDK, Vertex AI, Cloud Run, Tailwind CSS
- **Deploy:** `gcloud run deploy mcp-zero-trust-guard --source . --region us-central1 --allow-unauthenticated`

## Autor

**Israel Cassute (Zuba)** | *Segurança Digital & AI* — **ERR00723** | **Cassute International Group**
