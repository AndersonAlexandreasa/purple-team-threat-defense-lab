# 01. Estudo Conceitual: Ransomware e Estratégias de Resiliência

## 1. Visão Geral

O **ransomware** é uma categoria de malware cujo objetivo principal é impedir o acesso legítimo a dados ou sistemas — geralmente por meio de criptografia — exigindo pagamento (resgate) para restaurar a disponibilidade ou evitar o vazamento das informações (*double extortion*).

Do ponto de vista acadêmico e profissional, o estudo do ransomware envolve três pilares:
- **Mecânica criptográfica** (como a confidencialidade é convertida em negação de disponibilidade);
- **Telemetria de sistema** (como identificar o comportamento em tempo real);
- **Arquitetura de recuperação** (como tornar o ataque financeiramente inviável para o atacante).

---

## 2. Ciclo de Vida Conceitual

```mermaid
flowchart TD
    A["1. Acesso Inicial (Phishing, RDP exposto, vulnerabilidades)"] --> B["2. Descoberta e Movimentação Lateral"]
    B --> C["3. Inibição de Recuperação (Shadow Copies / Backups)"]
    C --> D["4. Criptografia de Arquivos (Híbrida)"]
    D --> E["5. Exibição da Nota de Resgate / Extorsão"]
```

### Por que a Criptografia Híbrida é utilizada na teoria?
Em implementações analisadas pela comunidade de segurança, observa-se um padrão recorrente que combina dois modelos criptográficos:
1. **Criptografia Simétrica (ex.: AES, ChaCha20):** Extremamente rápida para processar grandes volumes de dados em disco. Uma chave simétrica efêmera costuma ser gerada por arquivo ou por sessão.
2. **Criptografia Assimétrica (ex.: RSA, ECC):** A chave simétrica utilizada nos arquivos é cifrada com a **chave pública** do atacante embutida no artefato. Como apenas o atacante possui a **chave privada** correspondente, a descriptografia sem ela torna-se computacionalmente inviável quando implementada corretamente.

> **Reflexão técnica (Erro comum em implementações amadoras):** Em análises forenses de incidentes reais, pesquisadores frequentemente encontram falhas de implementação — como reutilização de vetores de inicialização (IV), geração previsível de números aleatórios ou chaves simétricas mantidas em memória/disco — que ocasionalmente permitem a criação de ferramentas legítimas de recuperação por equipes de resposta a incidentes.

---

## 3. Indicadores Comportamentais e Telemetria

Em vez de depender apenas de *hashes* (facilmente alterados por recompilação ou empacotamento), a defesa moderna foca em **Indicadores de Ataque (IoAs)**:

- **Padrões de I/O anômalos:** Um único processo abrindo, lendo, sobrescrevendo e renomeando centenas de arquivos por segundo em diretórios de usuário (`Documents`, `Desktop`, compartilhamentos SMB).
- **Aumento súbito de entropia:** Dados criptografados possuem distribuição estatística próxima da aleatoriedade uniforme (alta entropia de Shannon) em comparação com textos, planilhas ou imagens não comprimidas.
- **Manipulação de recuperação do sistema:** Tentativas de executar utilitários administrativos para apagar cópias de sombra, limpar logs de eventos ou desativar serviços de backup antes da fase de impacto.
- **Criação em massa de arquivos de instrução:** Gravação repetida de arquivos `.txt` ou `.html` idênticos em múltiplos diretórios logo após a modificação dos arquivos originais.

---

## 4. Arquitetura de Prevenção e Resposta

| Camada | Controle / Prática | Impacto na Mitigação |
| :--- | :--- | :--- |
| **Recuperação** | Estratégia de Backup **3-2-1-1-0** (3 cópias, 2 mídias, 1 externa, **1 imutável/offline**, 0 erros após teste) | Elimina a alavanca de extorsão de disponibilidade |
| **Endpoint** | EDR com proteção comportamental e *Controlled Folder Access* | Interrompe processos não confiáveis ao tentarem modificar pastas protegidas |
| **Identidade e Acesso** | Princípio do menor privilégio e remoção de permissões administrativas locais | Impede a desativação de serviços de backup e restringe o alcance a apenas pastas do usuário |
| **Rede** | Micro-segmentação e restrição de compartilhamentos SMB/RDP | Contém a propagação lateral entre estações e servidores |
| **Aplicação** | *Application Allowlisting* (WDAC / AppLocker) | Impede a execução de binários ou scripts Python não autorizados em ambiente corporativo |

---

## 5. Checklist de Resposta Rápida (Visão Blue Team)

1. **Isolar imediatamente** o host afetado da rede (via EDR ou desconexão física/lógica) sem desligar a máquina abruptamente, preservando evidências em memória RAM quando aplicável.
2. **Identificar o vetor de entrada** (conta comprometida, serviço exposto, anexo malicioso) antes de restaurar sistemas.
3. **Revogar credenciais e tokens de sessão** potencialmente expostos.
4. **Restaurar a partir de backups imutáveis verificados**, validando a ausência de persistência residual.
