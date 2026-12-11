# 05. Guia de Análise Forense e Triagem Pós-Incidente

Este documento complementa o estudo sob a perspectiva de **Perícia Digital e Resposta a Incidentes (DFIR)**, definindo procedimentos seguros de preservação, coleta de evidências e triagem para os dois cenários analisados neste repositório.

---

## 1. Princípios de Preservação e Ordem de Volatilidade (RFC 3227)

Antes de alterar arquivos ou reiniciar uma máquina suspeita, o analista deve preservar evidências seguindo a **ordem da mais volátil para a menos volátil**:

```mermaid
flowchart LR
    A["1. Memória RAM / Processos"] --> B["2. Conexões de Rede Ativas"]
    B --> C["3. Logs de Sistema e Sysmon"]
    C --> D["4. Artefatos em Disco e MFT"]
    D --> E["5. Backups e Logs Perimetrais"]
```

- **Contenção sem destruição:** Isolar o host pela rede (EDR ou desconexão de interface), evitando desligamento abrupto quando houver necessidade de captura de memória RAM.
- **Cadeia de custódia:** Todo artefato coletado deve receber cálculo imediato de hash (`SHA-256`), registro de data/hora em **UTC**, identificação da origem e nome do responsável pela coleta.

---

## 2. Roteiro de Triagem — Suspeita de Ransomware (`T1486` / `T1490`)

| Etapa | Artefato / Evidência | O que buscar na perícia |
| :--- | :--- | :--- |
| **1. Processos e RAM** | Lista de processos, linha de comando, DLLs carregadas | Processos em execução a partir de `%TEMP%`, `%APPDATA%` ou interpretadores anômalos |
| **2. Recuperação** | Logs de serviço VSS, `Security` / `Sysmon Event ID 1` | Execuções prévias de `vssadmin`, `wmic shadowcopy`, `wbadmin` ou `bcdedit` |
| **3. Sistema de Arquivos** | `$MFT`, `$UsnJrnl`, `Sysmon Event ID 11`, saída do FIM | Horário exato da primeira alteração (*patient zero*), extensão adicionada e rajada de escrita |
| **4. Acesso Inicial** | Logs de RDP (`Event ID 4624/4625`), navegador, cliente de e-mail | Origem do comprometimento (força bruta RDP, anexo malicioso, sessão SMB) |
| **5. Resiliência** | Inventário de backups offline/imutáveis | Validação de integridade (`SHA-256`) antes de iniciar a restauração em ambiente limpo |

---

## 3. Roteiro de Triagem — Suspeita de Keylogger e Exfiltração (`T1056.001` / `T1048`)

| Etapa | Artefato / Evidência | O que buscar na perícia |
| :--- | :--- | :--- |
| **1. Rede e Sockets** | Conexões TCP ativas, cache DNS, `Sysmon Event ID 3` | Conexões periódicas (*beaconing*) ou tráfego de saída para portas SMTP (`25`, `465`, `587`) |
| **2. Persistência** | Chaves `Run`/`RunOnce`, Tarefas Agendadas, pasta `Startup` | Entradas apontando para scripts ou binários sem assinatura digital em perfil de usuário |
| **3. Artefatos Locais** | Arquivos recentes em `%TEMP%`, `%APPDATA%`, `Prefetch` | Arquivos `.txt`/logs gravados repetidamente por processo em segundo plano sem janela |
| **4. Identidade** | Logs de autenticação (IAM / AD / IdP) | Acessos fora do padrão após a janela de exposição; revogação imediata de sessões e tokens |

---

## 4. Template de Registro de Cadeia de Custódia (Uso em Laboratório)

```markdown
- **ID da Evidência:** EVD-001
- **Data/Hora da Coleta (UTC):** AAAA-MM-DDTHH:MM:SSZ
- **Host / VM de Origem:** LAB-WIN11-01 (Rede Host-Only)
- **Coletor / Perito:** <Nome>
- **Descrição do Artefato:** Ex.: exportação de logs Sysmon (.evtx) ou relatório FIM (.json)
- **Hash SHA-256:** <64 caracteres hexadecimais>
- **Observações:** Método de aquisição (somente leitura) e armazenamento seguro
```

---

## 5. Relação com a Ferramenta Python do Repositório

O módulo [fim_entropy.py](../src/defensive_monitor/fim_entropy.py) auxilia diretamente na etapa de **triagem de integridade e entropia**, permitindo comparar uma pasta monitorada contra uma *baseline* previamente registrada e gerar um relatório JSON auditável com hashes `SHA-256`, variação de entropia e possíveis renomeações.
