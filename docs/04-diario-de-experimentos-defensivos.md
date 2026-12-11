# 04. Diário de Experimentos Defensivos e Telemetria de Laboratório

Este documento registra a metodologia e os roteiros de **experimentos estritamente defensivos** realizados em ambiente controlado (VM isolada), com o objetivo de validar controles de detecção, prevenção e resposta contra comportamentos típicos de ameaças.

---

## 1. Configuração do Ambiente de Teste

| Componente | Configuração Adotada | Finalidade |
| :--- | :--- | :--- |
| **Virtualização** | VM isolada (rede *Host-Only* / sem saída para Internet) | Garantir contenção total e reprodutibilidade via *snapshots* |
| **Privilégios** | Conta padrão (não administrativa) para testes de impacto | Validar eficácia do princípio do menor privilégio |
| **Telemetria** | Sysmon + Visualizador de Eventos / Logs de Firewall | Observar exatamente quais rastros cada ação gera |
| **Controle de Rede** | Regras de Firewall local/perimetral (*Ingress* + *Egress*) | Testar bloqueio de comunicações não autorizadas |

---

## 2. Roteiro de Experimentos Defensivos

### Experimento A — Validação de Telemetria de Processos e Rede (Sysmon / Logs)
- **Hipótese:** Uma estação configurada com políticas de auditoria adequadas registra a criação de interpretadores, escrita de arquivos em diretórios de perfil e tentativas de conexão externa.
- **Procedimento Seguro:**
  1. Tirar *snapshot* limpo da VM.
  2. Executar um comando administrativo benigno ou script de leitura simples em diretório de usuário.
  3. Inspecionar os logs gerados (ex.: `Event ID 1` para criação de processo, `Event ID 3` para conexão de rede, `Event ID 11` para criação de arquivo).
- **Critério de Sucesso:** Identificar processo pai, linha de comando completa, usuário executor e destino de rede nos logs centralizados.
- **Reflexão:** Sem telemetria habilitada na origem, alertas no SIEM tornam-se cegos para scripts executados via interpretadores legítimos (*Living off the Land*).

---

### Experimento B — Teste de Filtragem de Saída (*Egress Filtering*)
- **Hipótese:** Estações de trabalho comuns não devem conseguir iniciar conexões SMTP diretas para servidores externos, reduzindo o risco de exfiltração automatizada.
- **Procedimento Seguro:**
  1. Configurar regra de bloqueio de saída para portas `25`, `465` e `587` na VM de estação de trabalho (exceto para o *relay* corporativo autorizado, se houver).
  2. Testar a conectividade TCP (ex.: `Test-NetConnection` em ambiente de rede simulado) a partir da estação.
  3. Verificar se a tentativa bloqueada gera log explícito no firewall.
- **Critério de Sucesso:** Conexão negada e evento de bloqueio registrado com identificação da porta e do processo solicitante.
- **Reflexão:** Muitas redes auditadas em *pentests* possuem excelente proteção de entrada, mas permitem saída irrestrita. Bloquear portas de saída não essenciais dificulta tanto canais C2 quanto exfiltração simples.

---

### Experimento C — Verificação de Privilégio Mínimo e Proteção de Recuperação
- **Hipótese:** Um usuário padrão sem privilégios administrativos não consegue desativar serviços de segurança, alterar políticas de firewall ou remover cópias de recuperação do sistema.
- **Procedimento Seguro:**
  1. Autenticar-se com conta padrão (sem privilégios de administrador local).
  2. Consultar o status de serviços de proteção e permissões de diretórios de backup/recuperação.
  3. Validar que tentativas não privilegiadas recebem erro de acesso negado (`Access Denied`) e geram evento de auditoria.
- **Critério de Sucesso:** Controles críticos protegidos contra modificação em contexto de usuário comum.
- **Reflexão:** Em cenários reais, grande parte dos incidentes só escala para impacto total porque o usuário comprometido possuía privilégios administrativos locais desnecessários.

---

### Experimento D — Compreensão de Entropia de Arquivos na Detecção de Ransomware
- **Hipótese:** Arquivos em texto claro possuem baixa entropia estatística, enquanto arquivos comprimidos ou criptografados apresentam entropia elevada (próxima a `8.0` bits/byte em grandes volumes).
- **Procedimento Seguro:**
  1. Utilizar o módulo defensivo [fim_entropy.py](../src/defensive_monitor/fim_entropy.py) para gerar amostras benignas (`.txt` e `.zip`) em pasta temporária.
  2. Registrar uma *baseline* JSON com hashes `SHA-256` e entropia de Shannon inicial.
  3. Validar alertas automáticos ao comparar modificações, saltos abruptos de entropia e rajadas de alterações contra a *baseline*.
- **Comandos Reprodutíveis (PowerShell):**
  ```powershell
  $env:PYTHONPATH = "src"
  python -m defensive_monitor init-samples "$env:TEMP\lab_samples"
  python -m defensive_monitor analyze "$env:TEMP\lab_samples"
  python -m defensive_monitor baseline "$env:TEMP\lab_samples" --output "$env:TEMP\baseline.json"
  python -m defensive_monitor check "$env:TEMP\lab_samples" --baseline "$env:TEMP\baseline.json"
  ```
- **Evidências Observadas em Execução Local:**
  - `documento_texto_claro.txt` (`5520` bytes): entropia `4.2192` bits/byte (`high_entropy: false`).
  - `log_repetitivo.txt` (`4200` bytes): entropia `4.3573` bits/byte (`high_entropy: false`).
  - `pacote_comprimido.zip` (`480` bytes): entropia `6.2405` bits/byte (elevação visível em relação ao texto claro; arquivos compactados maiores aproximam-se de `7.8`–`8.0`).
  - Verificação da *baseline* sem alterações retornou `alert_count: 0` (código de saída `0`); nos testes unitários (`tests/test_fim_entropy.py`), a introdução de arquivos de alta entropia (`~7.84` bits/byte), renomeação e rajada disparou alertas automáticos com código de saída `1`.
- **Reflexão:** Entropia isolada gera falsos positivos (imagens, vídeos e pacotes `.zip`/`.docx` naturalmente têm entropia mais alta). Por isso, a detecção eficaz correlaciona múltiplos sinais comportamentais (salto de entropia + renomeação + rajada de I/O).

---

## 3. Template de Registro para Novos Cenários

Ao documentar novos testes no seu laboratório pessoal, utilize a estrutura abaixo:

```markdown
### [Nome do Experimento]
- **Data:** AAAA-MM-DD
- **Ambiente:** (SO, rede isolada, ferramentas de log)
- **Objetivo / Hipótese:** O que se deseja validar defensivamente
- **Evidências Observadas:** (Logs, regras acionadas, falsos positivos/negativos)
- **Ação de Melhoria:** (Ajuste de regra no firewall, política de endpoint ou alerta)
```
