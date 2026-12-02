# Incident Report: Web Application Attacks on shop.example.com

**Analyst:** Princewill
**Date of incident:** 18 November 2026
**Severity:** Critical. Attackers gained access to the admin panel and
stole the full customer and order databases, and a 48 MB site backup was
downloaded from the public website.

## 1. Summary
On 18 November 2026, shop.example.com was targeted by three separate
attackers. A directory brute-force scan from 203.0.113.77 found and
downloaded a publicly exposed backup file (backup.zip, ~48 MB). A login
brute-force from 198.51.100.200 guessed the admin password, then exported
the customer (~9.8 MB) and order (~15.5 MB) data. A SQL injection attempt
from 192.0.2.250 failed, but showed that the site does not handle user
input safely. The stolen customer data likely explains the strange emails
customers are reporting.
Urgent action: reset the admin password and enable MFA, remove backup.zip
from the website, warn customers about phishing, and report the breach as
required under the Nigeria Data Protection Act.

## 2. Evidence reviewed
Web server access log (access.log) for shop.example.com: 1,629 requests
covering 18 November 2026, 01:12:04 to 23:55:09.

## 3. Timeline
| Time | Event | Attacker |
|------|-------|----------|
| 01:12:04 | Directory brute-force scan begins (Gobuster) | 203.0.113.77 |
| 01:12:08 | backup.zip (~48 MB) found and downloaded | 203.0.113.77 |
| 01:12:44 | Scan ends | 203.0.113.77 |
| 03:04:52 | Login brute-force begins on /login (Python script) | 198.51.100.200 |
| 03:12:21 | Successful admin login after 340 failed attempts | 198.51.100.200 |
| 03:12:33 | Customer data exported (~9.8 MB) | 198.51.100.200 |
| 03:12:42 | Order data exported (~15.5 MB) | 198.51.100.200 |
| 14:40:11 | SQL injection attempts begin on /products | 192.0.2.250 |
| 14:42:25 | Last SQL injection attempt (all failed with 500 errors) | 192.0.2.250 |

## 4. Findings

**1. Directory brute-force from 203.0.113.77 (succeeded)**
The attacker used Gobuster to guess over 100 page names in 40 seconds,
getting 104 "not found" (404) responses. It found and downloaded a public
backup file, backup.zip (~48 MB), which may contain site code, database
data and passwords. It also found /admin, but was redirected to the login
page (302) and did not get in.
`grep "203.0.113.77" access.log | awk '{print $9}' | sort | uniq -c`
`grep "203.0.113.77" access.log | grep -v '" 404 '`

**2. Login brute-force from 198.51.100.200 (succeeded)**
A Python script made 340 failed login attempts (401) on /login, then
logged in successfully (302) at 03:12:21. It then accessed /admin and
/admin/users and exported the customer and order data. In total this IP
made 345 requests.
`grep "198.51.100.200" access.log | awk '{print $9}' | sort | uniq -c`
`grep "198.51.100.200" access.log | grep -v '" 401 '`

**3. SQL injection from 192.0.2.250 (failed)**
The attacker added SQL commands to the product page address, including
attempts to read usernames and passwords and to delete the users table.
Every attempt returned a server error (500), so no data was returned,
but the crashes show the site does not handle user input safely.
`grep "192.0.2.250" access.log | awk '{print $4, $7, $9, $10}'`

**4. Activity judged NOT part of an attack**
- 66.249.66.1 is Googlebot, Google's search crawler. It only requested
  normal pages, all returned 200, spread across the day. A reverse DNS
  lookup confirmed the IP belongs to Google (crawl-66-249-66-1.googlebot.com).
  `grep "66.249.66.1" access.log | awk '{print $9}' | sort | uniq -c`
  `nslookup 66.249.66.1 8.8.8.8`
- 34 of the 404s were requests for /favicon.ico (the browser tab icon)
  from normal visitors.
  `grep '" 404 ' access.log | grep -v "203.0.113.77" | awk '{print $7}' | sort | uniq -c`
- 8 of the 401s came from normal customers who mistyped their password
  once and then logged in successfully.
  `grep '" 401 ' access.log | grep -v "198.51.100.200" | wc -l`

## 5. Impact
- **Customers:** Their names, contact details and order history were
  stolen. Attackers can use this to scam them with convincing phishing
  emails that mention real orders, which matches the strange emails
  customers are already receiving.
- **The shop:** The backup file may contain the site's code, database and
  passwords or keys. With these, an attacker could take control of the
  site, for example by redirecting customer payments away from the
  shop's account.
- **Confidentiality and trust:** Customer information is no longer
  confidential, and the shop's reputation and customer trust are damaged.
  The breach may also have legal consequences under the Nigeria Data
  Protection Act.

## 6. Indicators of Compromise (IOCs)
| Type | Value |
|------|-------|
| Attacker IP (directory brute-force) | 203.0.113.77 |
| Attacker IP (login brute-force) | 198.51.100.200 |
| Attacker IP (SQL injection) | 192.0.2.250 |
| User agent / tool | gobuster/3.6 |
| User agent / tool | python-requests/2.32.3 |
| Exposed and downloaded file | /backup.zip |
| Admin pages accessed | /admin, /admin/users |
| Data exported | /admin/export?table=customers, /admin/export?table=orders |

## 7. Response actions
- **Contain:** Reset the admin password and enable MFA so the attacker
  cannot log in again. Remove backup.zip from the website. Block the three
  attacker IPs.
- **Eradicate:** Change every password and key that may be inside
  backup.zip, since the attacker has a copy. Check the admin panel for
  any changes the attacker made, such as new admin users. Fix the
  unsafe input handling exposed by the SQL injection attempt.
- **Recover:** Inform customers about the breach and warn them about
  phishing emails. Report the breach to the data protection regulator.
  Monitor the site and logs closely for any return of these IPs or tools.

## 8. Recommendations
- **Directory brute-forcing:** Never store backups in the public website
  folder. Use a WAF and rate limiting to block scanning tools that
  request hundreds of pages.
- **Login brute-forcing:** Rate limit and lock out logins after a few
  failed attempts, use a WAF to detect scripts, and require MFA on the
  admin account.
- **SQL injection:** Fix the root cause in the website code with
  parameterised queries and input validation. A WAF adds an extra layer.
- **Least privilege:** Admin and database accounts should only have the
  access they need. For example, the export feature should be limited.
- **Monitoring:** Set SIEM alerts for many 404s or 401s from one IP, a
  successful login after many failures, and SQL keywords in web requests.

## 9. Tools and commands used
All analysis was done on the command line using Git Bash.

| Command | What it did in this investigation |
|---------|-----------------------------------|
| `wc -l access.log` | Counted the requests in the log |
| `head` / `tail` | Showed the first and last lines to find the time range |
| `awk '{print $1}'` | Pulled out one column, e.g. the IP ($1) or status code ($9) |
| `sort \| uniq -c \| sort -nr` | Counted and ranked IPs and status codes |
| `grep "IP" access.log` | Showed only one visitor's requests |
| `grep -v` | Hid lines (e.g. all 404s) to show only what succeeded |
| `head -1` / `tail -1` | Found when each attacker started and stopped |
| `nslookup IP 8.8.8.8` | Checked that the Googlebot IP really belongs to Google |
