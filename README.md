# 🔍 LabScan 2.0

**Scanner de vulnerabilidades para laboratório, sem dependências externas.**

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![Dependências](https://img.shields.io/badge/depend%C3%AAncias-zero-brightgreen)
![SBOM](https://img.shields.io/badge/SBOM-CycloneDX%201.5-orange)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-lightgrey)

| Módulo | O que faz |
|---|---|
| **SCA** | Dependências com CVEs conhecidas via [OSV.dev](https://osv.dev), com versão corrigida. |
| **SAST** | 34 regras embutidas (CWE) + **plugins de regras em YAML**. |
| **Segredos** | Chaves, tokens e senhas expostos (valores sempre mascarados). |
| **Config** | Dockerfile, `.env`, permissões de arquivos. |
| **Imagens Docker** | Pacotes do SO (Debian/Alpine), dependências Python/Node, segredos e configuração da imagem, **sem executar a imagem**. |
| **SBOM** | Exporta inventário **CycloneDX 1.5** (JSON) com `purl` e vulnerabilidades. |
| **Dashboard** | Interface web local com gráficos, filtros, histórico e exportação. |

> ⚠️ **Uso ético:** use somente em software e imagens que você possui ou tem autorização para analisar. O LabScan apenas **lê** arquivos: não executa código, não explora falhas e não ataca nada.

## 📦 Instalação

```bash
git clone https://github.com/<seu-usuario>/labscan.git
cd labscan
python -m labscan --help          # sem instalar
# ou:
pip install .                     # cria o comando `labscan`
pip install ".[yaml]"             # opcional: parser YAML completo (PyYAML)
```

## 🚀 Uso rápido

```bash
# Código-fonte
labscan scan ./meu-projeto --html relatorio.html --sbom sbom.cdx.json

# Imagem Docker (nome, requer docker/podman) ou arquivo exportado
labscan image nginx:1.25
docker save minha-app:latest -o app.tar && labscan image app.tar

# Dashboard web
labscan serve --root ~/projetos

# Regras personalizadas
labscan scan . --rules ./rules --disable-rule JS-006
labscan rules --rules ./rules          # lista/valida as regras carregadas

# CI: falha (exit 1) se houver HIGH ou CRITICAL
labscan scan . --offline --fail-on high
```

`labscan CAMINHO` (sem subcomando) continua funcionando e equivale a `labscan scan CAMINHO`.

### Opções comuns (`scan` e `image`)

| Opção | Descrição |
|---|---|
| `--offline` | Não consulta a OSV.dev (SCA fica desativado). |
| `--json ARQ` / `--html ARQ` | Salva relatório. |
| `--sbom ARQ` | Salva SBOM CycloneDX 1.5. |
| `--min-severity N` | Severidade mínima exibida (padrão `LOW`). |
| `--fail-on N` | Código de saída `1` se houver achado ≥ N. |
| `--rules CAMINHO` | Arquivo/diretório de regras YAML (repetível). Só em `scan`. |
| `--disable-rule ID` | Desativa uma regra (repetível). Só em `scan`. |

## 🖥️ Dashboard web

```bash
labscan serve --root /home/usuario/projetos
# Abra: http://localhost:8765/?token=<token-impresso-no-terminal>
```

Recursos: nova análise (diretório ou imagem), histórico persistente (`~/.labscan`), gráfico por severidade e módulo, filtros e busca, detalhes por achado, aba de componentes e download de **JSON / SBOM / HTML**.

**Segurança do servidor**

- Escuta somente em `127.0.0.1` por padrão.
- Toda a API exige **token aleatório** gerado a cada execução.
- Valida o cabeçalho `Host` (proteção contra DNS rebinding).
- Análises de diretório só são permitidas **dentro de `--root`**.
- CSP com *nonce*, sem recursos externos; todo conteúdo exibido é inserido via `textContent`.
- Sem autenticação de usuários: **não exponha em redes não confiáveis** (`--host 0.0.0.0` exibe um aviso).

## 🐳 Imagens Docker

O LabScan lê o `tar` gerado por `docker save` (ou `podman save`), reconstrói o sistema de arquivos aplicando as camadas e *whiteouts*, e extrai:

- pacotes do SO: `dpkg` (inclui distroless `status.d`) e `apk` → CVEs para **Debian** e **Alpine**;
- dependências Python (`dist-info`), Node (`node_modules`) e lockfiles de aplicação;
- segredos em arquivos sensíveis (`.env`, `.npmrc`, chaves privadas…);
- configuração: usuário root, variáveis de ambiente com segredos, portas SSH/Telnet/RDP, ausência de `HEALTHCHECK`, `curl | sh` no histórico de build.

Outras distribuições (Ubuntu, RHEL…) recebem apenas a análise de aplicação, e o relatório informa isso.

## 🧾 SBOM (CycloneDX)

```bash
labscan scan . --sbom sbom.cdx.json
labscan image app.tar --sbom sbom.cdx.json
```

Gera `bomFormat: CycloneDX`, `specVersion: 1.5`, componentes com **purl** (`pkg:pypi/…`, `pkg:npm/…`, `pkg:deb/debian/…`, `pkg:apk/alpine/…`) e a seção `vulnerabilities` ligada por `bom-ref`. Compatível com Dependency-Track, Grype, etc.

## 🧩 Plugins de regras em YAML

```yaml
- id: ACME-001
  title: Uso de biblioteca criptográfica interna obsoleta
  pattern: 'legacy_crypto\.(encrypt|decrypt)\('   # regex; prefira aspas simples
  extensions: [".py", ".js"]                      # ou ["*"]
  severity: HIGH                                  # INFO|LOW|MEDIUM|HIGH|CRITICAL
  cwe: CWE-327
  recommendation: Migre para a biblioteca corporativa v2.

- id: JS-006        # mesmo id de uma regra embutida + enabled: false = desativa
  enabled: false
  title: desativada
  pattern: 'x'
```

- Regras com o **mesmo id** de uma embutida a **substituem**.
- Regras inválidas (regex quebrada, severidade desconhecida…) geram aviso e são ignoradas, sem derrubar a análise.
- Sem PyYAML, um parser mínimo cobre o subconjunto usado acima (lista de mapeamentos, strings, listas inline, booleanos). Para YAML mais complexo, instale `pyyaml`.
- Veja [`rules/example.yml`](rules/example.yml).

## 🔄 CI (GitHub Actions)

O repositório inclui `.github/workflows/ci.yml` (testes + auto-varredura com upload de relatório e SBOM). Para seus projetos:

```yaml
- run: python -m labscan scan . --html relatorio.html --sbom sbom.cdx.json --fail-on high
```

## ⚠️ Limitações

- SAST por **regex**: sem análise de fluxo de dados; há falsos positivos/negativos. Trate como pontos de revisão.
- SCA exige internet (OSV.dev) e só considera versões **fixadas**; severidade ausente na fonte é assumida `MEDIUM` (indicado no detalhe).
- Pacotes do SO: Debian e Alpine. O nome/versão usados são os do **pacote-fonte**, como na base OSV.
- Arquivos > 1 MB e binários são ignorados; análise de imagem tem limite de memória (~400 MB de conteúdo relevante).
- Não substitui testes de intrusão, revisão manual nem ferramentas comerciais.

## 🧪 Testes

```bash
python -m unittest discover -s tests -v
```

Cobrem o parser YAML, regras, SBOM/purl, varredura de imagem sintética (camadas e *whiteouts*) e a API do dashboard (token, Host, limites de `--root`).

## 🗺️ Roadmap

- [ ] Saída SARIF (GitHub Code Scanning)
- [ ] Supressão de falsos positivos (`# labscan:ignore`)
- [ ] Pacotes RPM e Ubuntu em imagens
- [ ] Scoring CVSS local e priorização (EPSS/KEV)
- [ ] Comparação entre análises (novo/corrigido)

## 🤝 Contribuindo

1. Fork → branch (`git checkout -b feature/x`) → commit → Pull Request.
2. Rode `python -m unittest discover -s tests` antes de enviar.
3. Novas regras SAST: adicione em `labscan/rules.py` (ou como YAML em `rules/`).

## 📄 Licença

MIT — veja [LICENSE](LICENSE).

## ⚖️ Aviso legal

Ferramenta fornecida "como está", sem garantias. Os autores não se responsabilizam por uso indevido ou análises sem autorização. Respeite a legislação aplicável (no Brasil, por exemplo, a Lei nº 12.737/2012 e a LGPD).
