# Projeto Prático: Análise Conceitual de Ameaças e Arquitetura de Defesa (Purple Team)

![Foco](https://img.shields.io/badge/Foco-Purple%20Team%20%26%20Defesa-blue)
![Status](https://img.shields.io/badge/Status-Documentado-brightgreen)
![Ambiente](https://img.shields.io/badge/Ambiente-Laborat%C3%B3rio%20Isolado-orange)

> **Nota de Escopo e Ética:** Este projeto adota a abordagem de **documentação detalhada de estudos, reflexões e aprendizados**, sem inclusão de códigos maliciosos funcionais, mecanismos de evasão ou scripts de exfiltração de dados. Todo o conteúdo tem caráter estritamente educacional, voltado para **análise defensiva, detecção de ameaças e prevenção**.

---

## Objetivo do Projeto

Consolidar o entendimento sobre o funcionamento teórico de duas categorias críticas de ameaças — **Ransomware** e **Keyloggers (com exfiltração)** — sob a ótica de **segurança ofensiva e defensiva (Purple Team)**, servindo como **portfólio técnico** ao mapear:

1. **Arquitetura conceitual e ciclo de vida** das ameaças;
2. **Telemetria, artefatos e indicadores comportamentais** gerados no sistema operacional e na rede;
3. **Estratégias de prevenção, detecção e resposta** baseadas em Defesa em Profundidade (*Defense in Depth*);
4. **Roteiros de experimentos defensivos** para validação prática de controles em laboratório isolado.

---

## Estrutura do Repositório

| Componente | Foco Principal | Link |
| :--- | :--- | :--- |
| **01. Estudo de Ransomware** | Ciclo de vida, criptografia híbrida (conceito), IoAs/IoCs e estratégias de resiliência | [01-ransomware-estudo-e-defesa.md](docs/01-ransomware-estudo-e-defesa.md) |
| **02. Estudo de Keylogger e Exfiltração** | Mecanismos de captura de entrada, canais de saída, detecção de anomalias e mitigação | [02-keylogger-estudo-e-defesa.md](docs/02-keylogger-estudo-e-defesa.md) |
| **03. Reflexão sobre Defesa em Profundidade** | Antivírus/EDR, Firewall (Egress), Sandboxing e conscientização do usuário | [03-defesa-em-profundidade.md](docs/03-defesa-em-profundidade.md) |
| **04. Diário de Experimentos Defensivos** | Roteiros e evidências de laboratório para validar telemetria, *egress filtering*, menor privilégio e entropia | [04-diario-de-experimentos-defensivos.md](docs/04-diario-de-experimentos-defensivos.md) |
| **05. Análise Forense e Triagem (DFIR)** | Ordem de volatilidade (RFC 3227), coleta de evidências e cadeia de custódia | [05-analise-forense-e-triagem.md](docs/05-analise-forense-e-triagem.md) |
| **Monitor Defensivo em Python** | Análise de entropia de Shannon, hash `SHA-256` e *File Integrity Monitoring* (FIM) | [fim_entropy.py](src/defensive_monitor/fim_entropy.py) |
| **Testes Automatizados** | Suíte `unittest` validando cálculos de entropia, *baseline* e alertas de rajada | [test_fim_entropy.py](tests/test_fim_entropy.py) |
| **Regras Sigma & Perfil Sysmon** | Regras de detecção (`T1490`, `T1048`, `T1486`) e configuração mínima de laboratório | [detections/README.md](detections/README.md) |

---

## Ferramenta Prática em Python (Blue Team / FIM)

O projeto inclui o pacote [defensive_monitor](src/defensive_monitor/__init__.py) (100% biblioteca padrão do Python, sem dependências externas) para apoiar estudos de detecção comportamental e triagem forense em diretórios isolados:

```powershell
# Executar a suíte de testes unitários
python -m unittest discover -s tests -v

# Gerar amostras benignas (.txt e .zip) e medir entropia / SHA-256
$env:PYTHONPATH = "src"
python -m defensive_monitor init-samples "$env:TEMP\lab_samples"
python -m defensive_monitor analyze "$env:TEMP\lab_samples"
python -m defensive_monitor baseline "$env:TEMP\lab_samples" --output "$env:TEMP\baseline.json"
python -m defensive_monitor check "$env:TEMP\lab_samples" --baseline "$env:TEMP\baseline.json"
```

---

## Mapeamento Conceitual (MITRE ATT&CK)

Relacionar o comportamento teórico de malwares com frameworks de mercado permite transformar conhecimento de ataque em regras concretas de detecção:

| Categoria | Tática / Técnica (MITRE ATT&CK) | Comportamento Observável | Contramedida Principal |
| :--- | :--- | :--- | :--- |
| **Ransomware** | Impact — *Data Encrypted for Impact* (`T1486`) | Alta taxa de leitura/escrita em disco, aumento abrupto de entropia dos arquivos, renomeação em massa | EDR comportamental, backups imutáveis (3-2-1-1-0), Controlled Folder Access |
| **Ransomware** | Impact — *Inhibit System Recovery* (`T1490`) | Execução de comandos para remoção de *Shadow Copies* ou desativação de recuperação | Monitoramento de linha de comando, privilégio mínimo, proteção contra adulteração |
| **Keylogger** | Collection / Credential Access — *Input Capture: Keylogging* (`T1056.001`) | Registro de hooks globais de teclado ou leitura repetitiva de estado de teclas | Monitoramento de APIs de hook, bloqueio de binários não assinados (WDAC/AppLocker) |
| **Keylogger** | Defense Evasion — *Masquerading / Hide Artifacts* (`T1036` / `T1564`) | Execução oculta sem janela visível, nomes enganosos ou persistência em chaves de inicialização | Auditoria de processos órfãos, análise de árvore de processos e integridade de registro |
| **Exfiltração** | Exfiltration — *Exfiltration Over Alternative Protocol* (`T1048`) | Conexões SMTP/TLS anômalas originadas de processos não relacionados a clientes de e-mail | *Egress Filtering* no firewall, inspeção TLS/DLP, bloqueio de portas SMTP de saída |

---

## Arquitetura de Segurança em Ambiente de Estudo

Mesmo ao trabalhar apenas com simulações benignas ou análise de artefatos, um profissional de segurança deve manter isolamento rigoroso:

```mermaid
flowchart LR
    Host["Máquina Host (Produção)"] -->|Isolamento Total| Hypervisor["Hypervisor (VMware / VirtualBox / KVM)"]
    Hypervisor --> LabVM["VM de Laboratório (Sem acesso à Internet)"]
    LabVM --> Snapshot["Snapshots Limpos antes de cada teste"]
    LabVM --> Logs["Coleta de Telemetria (Sysmon / Procmon / Wireshark)"]
```

Princípios adotados em laboratório seguro:
- **Rede isolada (`Host-Only` ou `Internal Network`)**: impede qualquer comunicação acidental externa.
- **Snapshots pré-execução**: garante reversão imediata do estado do sistema.
- **Contas sem privilégios administrativos**: testa o impacto real sob o princípio do menor privilégio.

---

## Principais Aprendizados da Jornada

1. **A conexão entre Pentest e Blue Team:** Compreender *como* uma técnica opera (ex.: hooks de teclado ou criptografia híbrida) torna evidente *quais rastros* ela deixa (chamadas de API, entropia de I/O, tráfego de saída inesperado).
2. **Prevenção não basta; visibilidade é essencial:** Controles preventivos reduzem a superfície de ataque, mas a detecção comportamental (EDR + logs centralizados) é o que interrompe incidentes em andamento.
3. **Autenticação moderna neutraliza captura de credenciais:** Mesmo diante de um comprometimento de entrada de teclado, mecanismos baseados em FIDO2/WebAuthn reduzem drasticamente o impacto da reutilização de senhas.
4. **O controle de saída (*Egress Filtering*) é frequentemente negligenciado:** Muitas organizações filtram bem o tráfego de entrada, mas permitem que qualquer processo na rede interna abra conexões SMTP ou HTTP/S arbitrárias para a internet.

---

## Competências Demonstradas (Portfólio Técnico)

- **Threat Modeling & MITRE ATT&CK:** Correlação entre táticas adversariais, telemetria de endpoint/rede e controles mitigadores.
- **Engenharia de Detecção:** Identificação de *Indicadores de Ataque (IoAs)* baseados em comportamento (entropia, I/O, *API hooks*, *beaconing* e conexões de saída anômalas).
- **Arquitetura de Defesa em Profundidade:** Integração de EDR/NGAV, *Egress Filtering*, *Sandboxing*, *Least Privilege*, FIDO2/MFA e backups imutáveis (`3-2-1-1-0`).
- **Documentação Técnica:** Comunicação clara entre visão ofensiva (*Pentest*) e defensiva (*Blue Team*) para tomada de decisão técnica e executiva.

## Publicação no GitHub

Para versionar e publicar este repositório como portfólio técnico:

```bash
git init
git add .
git commit -m "docs: adiciona estudo de ameacas, experimentos defensivos e defesa em profundidade"
git branch -M main
git remote add origin https://github.com/<seu-usuario>/<seu-repositorio>.git
git push -u origin main
```

