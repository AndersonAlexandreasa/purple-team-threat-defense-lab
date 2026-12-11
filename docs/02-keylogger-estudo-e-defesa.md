# 02. Estudo Conceitual: Keyloggers, Furtividade e Exfiltração

## 1. Visão Geral

Um **keylogger** é um mecanismo de monitoramento projetado para registrar as teclas pressionadas pelo usuário sem o seu consentimento. Quando combinado a técnicas de ocultação e envio automatizado de registros (por exemplo, via SMTP ou HTTP/S), torna-se um vetor crítico de **roubo de credenciais, espionagem corporativa e comprometimento de contas**.

---

## 2. Fundamentos Teóricos de Funcionamento

Do ponto de vista de arquitetura de sistemas operacionais, a captura de entrada de teclado em nível de software costuma ocorrer por meio de:

1. **API Hooks (Ganchos de Eventos):** Sistemas operacionais oferecem APIs legítimas para acessibilidade, atalhos globais e depuração. Aplicações maliciosas abusam dessas interfaces para interceptar eventos de teclado destinados a outras janelas.
2. **Polling de Estado de Teclas:** Consulta contínua e em alta frequência do estado do hardware/teclado junto ao subsistema gráfico.
3. **Drivers de Filtro (Kernel-Mode):** Interceptação em camadas inferiores do sistema operacional (exige privilégios elevados e assinatura de driver em sistemas modernos).

### O Conceito de "Furtividade" e seus Rastros
Na literatura de segurança, tentativas de tornar um coletor furtivo geralmente envolvem:
- Execução sem console ou interface gráfica visível;
- Nomes de processos ou arquivos que imitam utilitários legítimos do sistema (*Masquerading*);
- Persistência em inicialização do usuário (chaves `Run`, tarefas agendadas, pastas de *Startup*);
- Armazenamento temporário em diretórios ocultos ou temporários (`%TEMP%`, `%APPDATA%`) antes da exfiltração.

> **Ponto-chave para Defesa:** Mesmo sem interface visual, um processo em segundo plano que mantém *hooks* globais de entrada, grava continuamente em disco e inicia conexões externas periódicas gera anomalias claras na telemetria do sistema.

---

## 3. Fluxo de Exfiltração e Vetores de Detecção

```mermaid
sequenceDiagram
    participant U as Usuário
    participant OS as Subsistema de Entrada (SO)
    participant P as Processo Suspeito
    participant FW as Firewall / Proxy (Egress)
    participant S as Servidor Externo (SMTP / HTTPS)

    U->>OS: Digita credenciais / dados sensíveis
    OS-->>P: Evento interceptado via API Hook
    P->>P: Armazena buffer local (.txt / memória)
    P->>FW: Tentativa periódica de envio (ex.: porta 587/465)
    alt Sem Egress Filtering
        FW->>S: Tráfego permitido (Exfiltração concluída)
    else Com Egress Filtering + EDR
        FW--xP: Conexão SMTP bloqueada para processos não autorizados
        Note over FW,P: Alerta gerado no SIEM / EDR
    end
```

### Indicadores Comportamentais no Endpoint e na Rede
- **Chamadas de API sensíveis:** Processos não assinados ou interpretadores (como `python.exe` executado de diretório de usuário) registrando *hooks* globais de teclado.
- **Comportamento de rede atípico:** Estações de trabalho comuns abrindo conexões diretas nas portas `25`, `465` ou `587` (SMTP), ou comunicando-se periodicamente (*beaconing*) com servidores externos de correio ou APIs desconhecidas.
- **Acesso a arquivos temporários:** Leituras e escritas sequenciais pequenas e frequentes em arquivos `.txt` escondidos em pastas de perfil de usuário.

---

## 4. Estratégias de Mitigação e Contramedidas

### 4.1. Contramedidas contra Captura de Credenciais
- **MFA Resistente a Phishing (FIDO2 / WebAuthn / Passkeys):** Chaves criptográficas vinculadas ao domínio e validadas por presença física/biometria tornam senhas capturadas por keyloggers insuficientes para autenticação.
- **Gerenciadores de Senhas com Preenchimento Automático (Auto-fill):** Reduzem a necessidade de digitação manual de senhas longas, diminuindo a exposição a captura simples de teclado (embora não substituam a proteção contra leitura da área de transferência ou memória).
- **Políticas de Execução de Scripts e Binários:** Restringir interpretadores (Python, PowerShell irrestrito) em estações de usuários finais por meio de *Application Control* (WDAC/AppLocker).

### 4.2. Contramedidas contra Exfiltração
- **Egress Filtering (Filtragem de Saída):** Bloquear tráfego SMTP direto de saída a partir de estações de trabalho, permitindo comunicação de e-mail exclusivamente por servidores corporativos autorizados ou clientes aprovados.
- **Prevenção de Perda de Dados (DLP) e Proxy TLS:** Inspecionar tráfego de saída autorizado para identificar padrões sensíveis (credenciais, chaves de API, documentos confidenciais).
- **Monitoramento Centralizado (Sysmon + SIEM):** Correlacionar eventos de criação de processos, criação de arquivos e conexões de rede (`Event IDs 1, 3 e 11` no Sysmon, por exemplo).

---

## 5. Reflexão sob a Ótica de Pentest

Em testes de intrusão autorizados (*Red Team* / *Pentest*), o uso de captura de entrada costuma ser avaliado não pela complexidade do código em si, mas pelo que ele revela sobre a **maturidade defensiva do ambiente**:
- O endpoint permite que um script não assinado rode continuamente?
- O EDR alerta sobre o registro de *hooks* de teclado por um interpretador?
- O firewall permite que qualquer processo na rede interna envie dados via SMTP externo sem bloqueio ou alerta?

Responder a essas três perguntas orienta melhorias práticas e mensuráveis na postura de segurança da organização.
