# Splunk BOTS v3 — Multi-Stage Incident Investigation

## Executive Summary

This project documents a hands-on cybersecurity investigation using the Splunk Boss of the SOC v3 (BOTS v3) dataset.

The investigation focused on reconstructing a multi-stage intrusion by correlating Windows endpoint events, cloud audit logs, network traffic, and Linux system telemetry.

### Key Findings

- Suspicious LNK file distribution through OneDrive.
- Identical encoded PowerShell payloads on two Windows endpoints.
- Suspected privilege escalation and persistence mechanisms.
- Unauthorized local account creation and administrator group modification.
- Internal network reconnaissance.
- Command-and-control communication.
- Suspected exploitation of an internal Java web application.
- Linux reverse-shell activity.
- Potential data exfiltration.

The strongest evidence supports compromise of three systems: ABUNGST-L, FYODOR-L, and hoth.

This investigation was conducted in a controlled educational environment using a public cybersecurity training dataset.

---

## 1. Investigation Environment

| Component | Details |
|---|---|
| SIEM | Splunk Enterprise 9.1.10 |
| Operating System | Kali Linux |
| Deployment | Docker |
| Dataset | Splunk BOTS v3 |
| Index | botsv3 |
| Dataset Size | Approximately 2.08 million events |
| Analysis Language | SPL |

### Data Sources

- Windows Security Event Logs
- Sysmon
- Symantec Endpoint Protection
- Microsoft Office 365
- HTTP network telemetry
- TCP network telemetry
- Linux system and process logs

### Dataset Enumeration

```spl
index=botsv3
| stats count by sourcetype
| sort - count
```

![Host Inventory](screenshots/01_dataset_host_inventory.png)

![Dataset Time Range](screenshots/02_dataset_time_range.png)

![Source Type Inventory](screenshots/03_sourcetype_inventory.png)

---

## 2. Initial Access and Suspicious File Distribution

The investigation identified a suspicious Windows shortcut named:

`Bruce Birthday Happy Hour Pics.lnk`

Symantec Endpoint Protection reported a detection associated with Backdoor.PsEmpire on BGIST-L.

Further investigation of Office 365 audit logs revealed file distribution through OneDrive, including anonymous link creation and subsequent access.

```spl
index=botsv3 "Bruce Birthday Happy Hour Pics.lnk"
| stats count by host sourcetype
| sort - count
```

### Exposed Endpoints

| Host | Observation |
|---|---|
| BGIST-L | File exposure and endpoint detection |
| ABUNGST-L | File exposure and suspicious execution |
| FYODOR-L | File exposure and suspicious execution |
| JWORTOS-L | File exposure |
| PCERF-L | File exposure |
| BTUN-L | File exposure |
| BSTOLL-L | File exposure |
| MKRAEUS-L | File exposure |

File exposure does not necessarily establish successful malicious execution.

VirusTotal reputation checks did not provide independent confirmation of maliciousness. The investigation therefore continued using behavioral evidence.

![LNK File Hunting](screenshots/18_malicious_lnk_file_hunting.png)

![OneDrive Distribution Timeline](screenshots/19_onedrive_file_distribution_timeline.png)

![Affected Hosts](screenshots/20_lnk_download_affected_hosts.png)

---

## 3. PowerShell Execution and Payload Analysis

Sysmon Event ID 1 and Event ID 11 were used to investigate process creation and file creation activity.

On FYODOR-L, browser-related file activity was followed by encoded PowerShell execution.

Process GUID and Parent Process GUID correlation established a relationship between the observed browser process and subsequent PowerShell execution.

```spl
index=botsv3 sourcetype="*Sysmon*" host="FYODOR-L"
| rex "<EventID>(?<EventCode>\d+)</EventID>"
| rex "<Data Name='Image'>(?<Image>[^<]+)"
| rex "<Data Name='ProcessGuid'>(?<ProcessGuid>[^<]+)"
| rex "<Data Name='ParentProcessGuid'>(?<ParentProcessGuid>[^<]+)"
| rex "<Data Name='CommandLine'>(?<CommandLine>[^<]+)"
| table _time EventCode Image ProcessGuid ParentProcessGuid CommandLine
| sort _time
```

![Initial PowerShell Execution](screenshots/21_initial_powershell_execution.png)

![Process GUID Correlation](screenshots/23_process_guid_correlation.png)

![LNK and PowerShell Correlation](screenshots/24_lnk_and_powershell_file_correlation.png)

### Cross-Host Payload Comparison

Encoded PowerShell commands were extracted from ABUNGST-L and FYODOR-L.

| Host | Execution Time — August 20, 2018 | Base64 Length |
|---|---|---:|
| ABUNGST-L | 10:00:54.113 | 5312 |
| FYODOR-L | 10:01:41.243 | 5312 |

SHA-256 comparison confirmed identical encoded payload content.

```spl
index=botsv3 sourcetype="*Sysmon*" (host="ABUNGST-L" OR host="FYODOR-L")
| rex "<EventID>(?<EventCode>\d+)</EventID>"
| where EventCode=1
| rex "<Data Name='CommandLine'>(?<CommandLine>[^<]+)"
| rex field=CommandLine "(?i)-enc\s+(?<Base64>[A-Za-z0-9+/=]+)"
| eval Base64Length=len(Base64)
| eval PayloadHash=sha256(Base64)
| table _time host Base64Length PayloadHash
```

### Encoded Payload SHA-256

`dbac8f39953b2d1ae9218d5a95b97062e9202d2c9c735bb1f10b161499bdac4c`

This hash represents the extracted Base64 text rather than a malicious executable or decoded binary.

![Identical Payload Hash](screenshots/27_identical_powershell_payload_hash.png)

Static decoding revealed behavior consistent with a PowerShell Empire stager, including references to the external command-and-control address:

`45.77.53.176`

The suspicious commands were analyzed without executing the payload.

![PowerShell Decoding](screenshots/11_powershell_decoding_and_c2.png)

![Decoded C2 Address](screenshots/25_decoded_powershell_c2_address.png)

![Suspicious Process Timeline](screenshots/08_suspicious_process_timeline.png)

![Suspicious Process Execution](screenshots/17_suspicious_process_execution.png)

---

## 4. Privilege Escalation and Persistence

Further analysis of FYODOR-L identified activity associated with privilege escalation and persistence.

Observed indicators included:

- Local privilege enumeration.
- Suspected UAC bypass involving fodhelper.exe.
- Creation of a local account named svcvnc.
- Local account enablement and password reset.
- Modification of the local Administrators group.
- A scheduled-task command associated with an Updater task.

### Relevant Windows Security Events

| Event ID | Description |
|---|---|
| 4720 | User account created |
| 4722 | User account enabled |
| 4724 | Password reset attempt |
| 4732 | Member added to a security-enabled local group |

![Local Account Creation](screenshots/07_local_account_creation.png)

![Local Account Enabled](screenshots/04_local_account_enabled.png)

![Password Reset](screenshots/05_local_account_password_reset.png)

![Administrator Group Modification](screenshots/06_local_admin_group_modification.png)

![Privilege Escalation and Persistence](screenshots/22_privilege_escalation_and_persistence.png)

![UAC Bypass Evidence](screenshots/29_powershell_execution_and_uac_bypass.png)

The account-related Security events provide evidence of account manipulation. The scheduled-task command indicates an attempted persistence mechanism, but successful task execution was not independently confirmed.

---

## 5. Internal Network Discovery and Data Staging

The investigation identified process activity consistent with internal reconnaissance and service discovery.

Archive-related activity was also observed on FYODOR-L, including references to archive.tar.

These actions may indicate preparation for data collection or transfer. The archive contents were not independently verified.

![Internal Network Discovery](screenshots/09_internal_network_discovery.png)

![Data Archiving](screenshots/10_data_archiving.png)

---

## 6. Windows Command and Control

The decoded PowerShell payload provided an external IP address for further investigation.

### Suspected C2 Infrastructure

| Indicator | Value |
|---|---|
| Destination IP | 45.77.53.176 |
| Primary Destination Port | 443 |
| Associated Process | powershell.exe |

Sysmon Event ID 3 and TCP network telemetry were correlated to identify affected endpoints.

```spl
index=botsv3 sourcetype="*Sysmon*" "45.77.53.176"
| rex "<EventID>(?<EventCode>\d+)</EventID>"
| rex "<Data Name='SourceIp'>(?<SourceIp>[^<]+)"
| rex "<Data Name='DestinationIp'>(?<DestinationIp>[^<]+)"
| rex "<Data Name='DestinationPort'>(?<DestinationPort>[^<]+)"
| rex "<Data Name='Image'>(?<Image>[^<]+)"
| where EventCode=3 AND DestinationIp="45.77.53.176"
| stats count by host SourceIp DestinationIp DestinationPort Image
| sort - count
```

### Identified Windows Endpoints

| Host | Source IP | Sysmon Network Events |
|---|---|---:|
| FYODOR-L | 192.168.70.186 | 3850 |
| ABUNGST-L | 192.168.24.128 | 1070 |
| Total | | 4920 |

The repeated connections, matching PowerShell payloads, and process-level network attribution strongly support command-and-control activity.

![C2 Cross-Source Correlation](screenshots/12_c2_cross_source_correlation.png)

![Affected Hosts and Ports](screenshots/13_c2_affected_hosts_and_ports.png)

![Sysmon Event Correlation](screenshots/14_sysmon_event_correlation.png)

![PowerShell C2 Connection](screenshots/15_powershell_c2_connection.png)

![ABUNGST C2 Connections](screenshots/26_abungst_powershell_c2_connections.png)

![Windows C2 Scope and Timeline](screenshots/28_windows_c2_scope_and_timeline.png)

---

## 7. Internal Web Application Exploitation

The investigation was expanded beyond Windows endpoints to identify potential activity against internal Linux infrastructure.

### Target Server

| Indicator | Value |
|---|---|
| Hostname | hoth |
| Internal IP | 192.168.9.30 |
| Application Port | 8080 |
| Application Context | Java / Apache Tomcat |

HTTP telemetry revealed suspicious requests containing OGNL-like expressions consistent with an attempt to exploit a Java web application.

Windows process telemetry also revealed suspicious iexplorer.exe activity associated with internal network communication.

The correlation between HTTP requests, Windows process activity, and subsequent Linux process events supports a lateral exploitation hypothesis.

The exact CVE was not independently established.

![Linux Server Log Sources](screenshots/30_linux_server_log_sources.png)

![Suspected OGNL Exploitation](screenshots/31_suspected_ognl_exploitation.png)

![FYODOR Exploit-Related Evidence](screenshots/32_fyodor_exploit_command_evidence.png)

---

## 8. Linux Compromise and Reverse Shell

Linux process telemetry revealed suspicious shell and netcat activity associated with the Tomcat service context.

Network telemetry independently identified communication between the Linux server and the same external IP address previously associated with Windows PowerShell activity.

| Indicator | Value |
|---|---|
| Compromised Host | hoth |
| Internal IP | 192.168.9.30 |
| External IP | 45.77.53.176 |
| Destination Port | 8088 |
| Observed Processes | bash, nc |

Repeated process observations appeared at approximately 30-second intervals. This interval may reflect process telemetry sampling rather than a verified network beacon interval.

The combined endpoint and network evidence supports reverse-shell activity on the Linux server.

![Encoded PowerShell and Reverse Shell](screenshots/16_encoded_powershell_and_reverse_shell.png)

![Linux Reverse Shell Network Traffic](screenshots/34_linux_reverse_shell_network_traffic.png)

![Linux Reverse Shell Process Evidence](screenshots/35_linux_reverse_shell_process_evidence.png)

---

## 9. Cross-Platform Correlation and Potential Exfiltration

The following search was used to compare network activity associated with the suspected C2 server.

```spl
index=botsv3 sourcetype="stream:tcp" "45.77.53.176"
| stats count sum(bytes_in) sum(bytes_out) by src_ip dest_ip dest_port
| sort - count
```

### Network Traffic Summary

| Source IP | Destination IP | Port | TCP Records |
|---|---|---:|---:|
| 192.168.70.186 | 45.77.53.176 | 443 | 3884 |
| 192.168.24.128 | 45.77.53.176 | 443 | 1071 |
| 192.168.9.30 | 45.77.53.176 | 8088 | 2 |
| 45.77.53.176 | 192.168.9.30 | 40552 | 2 |
| 192.168.70.186 | 45.77.53.176 | 3333 | 1 |

### Potential Data Exfiltration

A separate TCP record associated with FYODOR-L and destination port 3333 revealed asymmetric traffic.

| Metric | Bytes |
|---|---:|
| bytes_in | 39,123 |
| bytes_out | 5,758,827 |

The outbound-to-inbound ratio was approximately 147:1.

Combined with observed archive activity, this represents a potential data exfiltration indicator.

However, the transferred contents were not recovered, and successful unauthorized data disclosure could not be confirmed.

![C2 Network Traffic Analysis](screenshots/33_c2_network_traffic_analysis.png)

![Cross-Platform Correlation](screenshots/36_cross_platform_c2_correlation.png)

---

## 10. Incident Timeline

| Date / Time — 2018 | Observed Activity |
|---|---|
| August 19, 12:26–14:25 | ABUNGST-L PowerShell C2 network events |
| August 19, 13:10–15:08 | FYODOR-L PowerShell C2 network events |
| August 20, 09:57–09:59 | OneDrive upload and anonymous sharing activity |
| August 20, 09:59–10:03 | Suspicious shortcut-related file activity on multiple endpoints |
| August 20, 10:00:54 | Encoded PowerShell execution on ABUNGST-L |
| August 20, 10:01:41 | Matching PowerShell execution on FYODOR-L |
| August 20, approximately 10:07–10:10 | Privilege escalation and persistence-related activity |
| August 20, approximately 11:05–11:34 | Suspicious internal web application requests |
| August 20, approximately 11:14 onward | Linux reverse-shell-related process observations |

### Timeline Limitations

The timeline contains timestamps from different telemetry sources, including Sysmon UtcTime and Splunk event time.

A complete normalization of all source timestamps was not established.

The earliest observed C2 connection does not necessarily establish the time of initial compromise or identify patient zero.

---

## 11. Indicators of Compromise

| Type | Indicator |
|---|---|
| External IP | 45.77.53.176 |
| C2 Port | 443 |
| Linux C2-Related Port | 8088 |
| Potential Exfiltration Port | 3333 |
| Suspicious File | Bruce Birthday Happy Hour Pics.lnk |
| Detection Name | Backdoor.PsEmpire |
| Suspicious Account | svcvnc |
| Scheduled Task Name | Updater |
| Suspicious Executable Name | iexplorer.exe |
| Windows Host | ABUNGST-L |
| Windows Host | FYODOR-L |
| Linux Host | hoth |

### Encoded Payload Hash

SHA-256:

`dbac8f39953b2d1ae9218d5a95b97062e9202d2c9c735bb1f10b161499bdac4c`

These are historical indicators from the BOTS v3 training dataset and should be interpreted in their original investigative context.

---

## 12. MITRE ATT&CK Mapping

| Technique ID | Technique | Case Evidence |
|---|---|---|
| T1204.002 | Malicious File | Suspected LNK-related execution |
| T1059.001 | PowerShell | Encoded PowerShell execution |
| T1027 | Obfuscated Files or Information | Base64-encoded payload |
| T1548.002 | Bypass User Account Control | Suspected UAC bypass |
| T1136.001 | Local Account | Unauthorized account creation |
| T1053.005 | Scheduled Task | Persistence-related command |
| T1046 | Network Service Discovery | Internal network reconnaissance |
| T1071.001 | Web Protocols | C2-related web communication |
| T1210 | Exploitation of Remote Services | Suspected internal application exploitation |
| T1059.004 | Unix Shell | Linux reverse-shell activity |
| T1560.001 | Archive via Utility | Archive-related activity |
| T1041 | Exfiltration Over C2 Channel | Potential data transfer, unconfirmed |

---

## 13. Incident Response Recommendations

For an equivalent real-world incident:

1. Isolate the identified compromised endpoints.
2. Preserve endpoint, network, cloud, and Linux forensic evidence.
3. Restrict suspicious outbound communication.
4. Revoke the malicious file-sharing link.
5. Investigate other endpoints exposed to the suspicious shortcut.
6. Review unauthorized accounts and administrator group modifications.
7. Investigate scheduled tasks and registry persistence.
8. Patch and isolate the affected internal web application.
9. Review archive-related activity and potential unauthorized data transfers.
10. Develop behavioral SIEM detection rules based on the identified activity.

---

## 14. Conclusion

This investigation reconstructed a suspected multi-stage intrusion involving both Windows and Linux infrastructure.

The correlation of cloud audit logs, endpoint telemetry, process relationships, encoded payload hashes, and network traffic provided evidence supporting malicious execution, command-and-control activity, privilege escalation, persistence-related activity, and internal exploitation.

The investigation also identified potential data exfiltration without treating unverified data transfer as confirmed data theft.

### Skills Demonstrated

- Splunk Enterprise
- Search Processing Language (SPL)
- Regular expressions and field extraction
- Windows Security Event Log Analysis
- Sysmon Event Analysis
- Process and Parent Process GUID Correlation
- Base64 Payload Analysis
- SHA-256 Hash Comparison
- Threat Hunting
- IOC Identification
- Network Traffic Analysis
- Command-and-Control Investigation
- Cloud Audit Log Analysis
- Linux Process Investigation
- Incident Timeline Reconstruction
- MITRE ATT&CK Mapping
- Incident Response Reporting
- Cross-Platform Evidence Correlation

---

## References

- [Splunk BOTS v3 Dataset](https://github.com/splunk/botsv3)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [Investigation Screenshots](screenshots/)
