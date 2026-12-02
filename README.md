# Cloud Security Journey
My hands-on journey from data analyst to SOC analyst, building real
investigations and documenting what I learn.

## Projects

### 1. SSH Brute-Force Investigation
Investigated a Linux server log (auth.log) to find out whether the server
was attacked, who did it, and what they did after getting in.

**Key findings:** 612 failed logins from one IP, a successful break-in,
stolen password hashes, a hidden admin backdoor, and a suspected malicious
download, all completed in under 3 minutes.

**Skills:** Linux command line, log analysis, grep, incident timeline,
Indicators of Compromise (IOCs), incident response (contain, eradicate,
recover)

[Read the full incident report](INCIDENT_REPORT.md)


### 2. Web Application Attack Investigation
Investigated a web server access log for an online shop to find out who
was attacking it and what they took.

**Key findings:** three separate attacks in one day: a directory
brute-force that downloaded an exposed 48 MB backup file, a login
brute-force that broke into the admin panel and exported customer and
order data, and a failed SQL injection attempt.

**Skills:** Web log analysis, HTTP status codes, awk, grep, DNS
verification, attack identification (brute-force, SQL injection),
incident response

[Read the full incident report](INCIDENT_REPORT_CASE2.md)

## Tools
Linux / Bash • Git & GitHub • VS Code