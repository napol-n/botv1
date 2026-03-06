# Security Operations Center (SOC) Incident Analysis using Splunk

## 1. Introduction

This project analyzes Intrusion Detection System (IDS) logs collected in
Splunk to identify and investigate 15 types of cyber attacks detected in
a simulated environment. The analysis includes attack classification,
SOC investigation workflow, MITRE ATT&CK mapping, cyber kill chain
stages, incident response playbooks, and Splunk detection queries.

## 2. SOC Investigation Workflow

1.  **Alert Identification**
    -   Review alert details: timestamp, source IP, destination IP,
        attack type, severity.
2.  **Log Analysis**
    -   Correlate IDS, firewall, web server, and endpoint logs.
3.  **Threat Verification**
    -   Determine if the alert is a true positive, false positive, or
        benign activity.
4.  **Risk Assessment**
    -   Critical: Immediate escalation
    -   High: Investigate and escalate if needed
    -   Medium: Monitor and analyze
    -   Low: Log and monitor
5.  **Escalation**
    -   Escalate to SOC Tier 2 or Incident Response team if malicious.

## 3. Attack Kill Chain

  Stage                   Description
  ----------------------- ------------------------------------
  Reconnaissance          Attacker scans for vulnerabilities
  Weaponization           Attacker prepares exploit payload
  Delivery                Payload delivered to target
  Exploitation            Vulnerability exploited
  Installation            Malware or shell installed
  Command & Control       Attacker controls compromised host
  Actions on Objectives   Data theft or further compromise

## 4. MITRE ATT&CK Mapping

  Attack                          Technique                           ATT&CK ID
  ------------------------------- ----------------------------------- -----------
  Bash Shellshock                 Command Execution                   T1059
  SQL Injection                   Exploit Public-Facing Application   T1190
  XXE Attack                      Exploit Application                 T1190
  PHP CGI Injection               Command Execution                   T1059
  PhpMoAdmin RCE                  Exploit Public-Facing Application   T1190
  Plone Zope RCE                  Command Execution                   T1059
  Acunetix Scanner                Active Scanning                     T1595
  Apache Camel XXE                Exploit Public-Facing Application   T1190
  Apache mod_rpaf DoS             Endpoint Denial of Service          T1499
  Apache Roller OGNL              Exploit Public-Facing Application   T1190
  Drupal XMLRPC DoS               Endpoint DoS                        T1499
  SharePoint XSS                  Script Execution                    T1059
  Windows Reverse Shell           Command & Control                   T1105
  GlassFish Directory Traversal   Data from Local System              T1005
  VMware Directory Traversal      Data from Local System              T1005

## 5. Splunk Alert Queries

### Shellshock

    index=* attack="Bash.Function.Definitions.Remote.Code.Execution"
    | table _time srcip dstip attack severity

### SQL Injection

    index=* attack="HTTP.URI.SQL.Injection"
    | table _time srcip dstip attack severity

### XXE Attack

    index=* attack="HTTP.XXE"
    | table _time srcip dstip attack severity

### PHP CGI Argument Injection

    index=* attack="PHP.CGI.Argument.Injection"
    | table _time srcip dstip attack severity

### PhpMoAdmin Remote Code Execution

    index=* attack="PhpMoAdmin.moadmin.php.Unauthenticated.Remote.Code.Execution"
    | table _time srcip dstip attack severity

### Plone Zope RCE

    index=* attack="Plone.Zope.Remote.Command.Execution"
    | table _time srcip dstip attack severity

### Acunetix Scanner

    index=* attack="Acunetix.Web.Vulnerability.Scanner"
    | table _time srcip dstip attack severity

### Apache Camel XXE

    index=* attack="Apache.Camel.XSLT.Component.XXE"
    | table _time srcip dstip attack severity

### Apache mod_rpaf DoS

    index=* attack="Apache.HTTP.Server.mod_rpaf.X_Forwarded_For.DoS"
    | table _time srcip dstip attack severity

### Apache Roller OGNL Injection

    index=* attack="Apache.Roller.OGNL.Injection.Remote.Code.Execution"
    | table _time srcip dstip attack severity

### Drupal XMLRPC DoS

    index=* attack="Drupal.Core.xmlrpc.php.Internal.Entity.Expansion.DoS"
    | table _time srcip dstip attack severity

### SharePoint XSS

    index=* attack="MS.SharePoint.Server.scriptresx.ashx.XSS"
    | table _time srcip dstip attack severity

### Windows Reverse Shell

    index=* attack="MS.Windows.CMD.Reverse.Shell"
    | table _time srcip dstip attack severity

### GlassFish Directory Traversal

    index=* attack="Oracle.GlassFish.Server.ThemeServlet.Directory.Traversal"
    | table _time srcip dstip attack severity

### VMware Directory Traversal

    index=* attack="VMware.Server.Directory.Traversal"
    | table _time srcip dstip attack severity

## 6. Incident Response Playbook

**Detection** - SIEM detects suspicious attack patterns.

**Analysis** - SOC analyst reviews logs and context.

**Containment** - Block malicious IPs. - Isolate affected systems.

**Eradication** - Patch vulnerabilities. - Remove malicious scripts or
shells.

**Recovery** - Restore systems and monitor network.

**Lessons Learned** - Update SOC detection rules. - Improve monitoring
and patch management.

## 7. Conclusion

The Splunk-based analysis demonstrates how SIEM tools enable SOC teams
to detect and investigate multiple web and system attacks including SQL
injection, remote code execution, XXE, and denial-of-service. Mapping
these events to MITRE ATT&CK and the cyber kill chain provides
structured threat analysis and helps organizations improve their
incident response capabilities.
