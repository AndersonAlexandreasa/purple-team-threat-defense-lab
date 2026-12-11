# Regras de Detecção e Telemetria (Blue Team)

Este diretório reúne **regras de detecção no padrão Sigma** e um **perfil mínimo de telemetria Sysmon** para estudo em laboratório isolado, conectando os comportamentos teóricos de ameaças mapeados no [README](../README.md) a sinais concretos de monitoramento.

## Estrutura

| Arquivo | Tipo | Técnica MITRE ATT&CK | O que detecta |
| :--- | :--- | :--- | :--- |
| [win_inhibit_system_recovery.yml](sigma/win_inhibit_system_recovery.yml) | Sigma (Process Creation) | `T1490` | Comandos de remoção de Shadow Copies ou desativação de recuperação do sistema |
| [win_python_suspicious_smtp_egress.yml](sigma/win_python_suspicious_smtp_egress.yml) | Sigma (Network Connection) | `T1048` / `T1056.001` | Interpretadores de script abrindo conexões diretas em portas SMTP (`25`, `465`, `587`) |
| [win_mass_file_creation_user_dirs.yml](sigma/win_mass_file_creation_user_dirs.yml) | Sigma (File Event + Aggregation) | `T1486` | Criação/alteração anômala em rajada de arquivos em pastas de usuário |
| [sysmon-lab-filter.xml](sysmon/sysmon-lab-filter.xml) | Sysmon Config | `T1486`, `T1490`, `T1048` | Coleta mínima focada nos Event IDs `1`, `3` e `11` para VM Windows de laboratório |

## Como usar no laboratório

1. **Sysmon (VM Windows isolada):**
   ```powershell
   sysmon64.exe -accepteula -i detections\sysmon\sysmon-lab-filter.xml
   ```
2. **Conversão de regras Sigma (opcional com `sigma-cli`):**
   As regras `.yml` seguem o esquema padrão Sigma (`logsource`, `detection`, `falsepositives`, `level`) e podem ser traduzidas para consultas Splunk, Elastic/Lucene ou PowerShell/Evtx no SIEM de estudo.
