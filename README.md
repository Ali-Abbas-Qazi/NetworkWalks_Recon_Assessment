# Penetration Testing Report: Reconnaissance & Network Discovery

### Practical Security Assessment | Attack Surface Enumeration & Infrastructure Mapping

![Phase](https://img.shields.io/badge/Phase_1-OSINT_%26_Footprinting-blue?style=for-the-badge)
![Phase](https://img.shields.io/badge/Phase_2-Network_Discovery_%26_Scanning-green?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Completed-brightgreen?style=for-the-badge)
![Auth](https://img.shields.io/badge/Authorization-Fully_Authorized-orange?style=for-the-badge)

---

| **Field** | **Detail** |
| :--- | :--- |
| **Lead Pentester / Security Analyst** | Ali Abbas Qazi |
| **LinkedIn** | [linkedin.com/in/ali-abbas-qazi](https://www.linkedin.com/in/ali-abbas-qazi/) |
| **GitHub** | [github.com/Ali-Abbas-Qazi](https://github.com/Ali-Abbas-Qazi) |
| **External Target** | `networkwalks.com` (Designated Assessment Target) |
| **Internal Target** | Local Subnet / Private Lab Environment (`192.168.1.0/24`) |
| **Authorization Status** | ✅ Fully Authorized — Lab Scope |
| **Phases Completed** | Phase 1 (OSINT & Footprinting) · Phase 2 (Network Discovery & Scanning) |
| **Assessment Date** | September 2026 |

---

## ⚖️ Legal & Ethical Disclaimer

> **NOTICE:** All reconnaissance, scanning, and enumeration activities documented in this report were performed exclusively within the boundaries of a fully authorized, scope-defined security assessment. No unauthorized systems were targeted. The techniques, tools, and findings presented herein are intended solely for defensive security improvement, vulnerability identification, and educational demonstration within the confines of the defined engagement scope. Unauthorized replication of these techniques against systems without explicit written consent is prohibited and may violate applicable laws including the Computer Fraud and Abuse Act (CFAA), the Computer Misuse Act (CMA), and equivalent regional legislation.

---

## 📋 Assessment Scope & Technical Stack

This engagement follows a structured **outside-in methodology** — transitioning from external public perimeter profiling of the target domain (`networkwalks.com`) to internal subnet host discovery and infrastructure mapping within a private lab environment.

### Tool Inventory

| # | Tool | Platform | Phase | Primary Security Objective |
| :---: | :--- | :--- | :---: | :--- |
| 1 | `whois` | Kali Linux | 1 | Domain registrar intelligence, registration timeline, privacy proxy detection |
| 2 | `whatweb` | Kali Linux | 1 | Web application fingerprinting, CMS/plugin version enumeration |
| 3 | `nslookup` | Kali Linux | 1 | Forward DNS resolution, authoritative IP mapping |
| 4 | `curl -I` | Kali Linux | 1 | HTTP response header inspection, server banner extraction |
| 5 | `wafw00f` | Kali Linux | 1 | Web Application Firewall (WAF) detection and fingerprinting |
| 6 | `dnsrecon` | Kali Linux | 1 | DNS zone enumeration, MX/TXT/SRV/SOA record discovery |
| 7 | `ifconfig` | Kali Linux | 2 | Local network interface identification, subnet determination |
| 8 | `nmap -sn` (Zenmap) | Kali Linux | 2 | Subnet ping sweep, live host discovery, MAC/vendor extraction |

---

## 🔍 Phase 1: External Surface Reconnaissance & OSINT

**Target:** `networkwalks.com`
**Objective:** Enumerate the external attack surface — domain registration intelligence, web technology stack, DNS infrastructure, HTTP server configuration, and perimeter defenses.

---

### 1.1 WHOIS Domain & Registrar Intelligence

**Command Executed:**
```bash
whois networkwalks.com
```

**Key Findings:**

| Attribute | Value |
| :--- | :--- |
| **Domain Name** | `NETWORKWALKS.COM` |
| **Registry Domain ID** | `2452319255_DOMAIN_COM-VRSN` |
| **Registrar** | GoDaddy.com, LLC (IANA ID: 146) |
| **Creation Date** | 2019-11-06 |
| **Updated Date** | 2025-11-12 |
| **Expiry Date** | 2027-11-06 |
| **Registrant Organization** | Domains By Proxy, LLC (Privacy Shield Active) |
| **Registrant Location** | Tempe, Arizona, US |
| **Name Servers** | `NS6135.HOSTGATOR.COM`, `NS6136.HOSTGATOR.COM` |
| **Additional Name Servers** | `NS29.DOMAINCONTROL.COM`, `NS30.DOMAINCONTROL.COM` |
| **DNSSEC** | ❌ Unsigned |
| **Domain Lock Status** | `clientDeleteProhibited`, `clientRenewProhibited`, `clientTransferProhibited`, `clientUpdateProhibited` |

**Adversary Risk Analysis:**
- **Privacy proxy active** (Domains By Proxy, LLC) — shields registrant identity, but the proxy provider itself is identifiable and can be correlated across assets.
- **Dual nameserver infrastructure** reveals a split between HostGator (hosting provider) and GoDaddy DomainControl (registrar DNS), indicating possible migration or redundancy configuration.
- **DNSSEC unsigned** — domain is susceptible to DNS cache poisoning and spoofing attacks. An attacker could forge DNS responses to redirect traffic.
- **Domain lock flags** are properly configured, mitigating unauthorized domain hijacking via registrar-level attacks.

**Screenshot:**
![WHOIS Results](./PM1/Images/Whois%20Results.png)

---

### 1.2 Web Application & CMS Fingerprinting

**Command Executed:**
```bash
whatweb networkwalks.com
```

**Key Findings:**

| Attribute | Value |
| :--- | :--- |
| **Resolved IP** | `192.232.216.135` |
| **HTTP Server** | Apache |
| **CMS** | WordPress `7.1.1` |
| **CMS Plugin** | WordPress Download Manager `3.3.58` |
| **JavaScript Libraries** | jQuery `3.7.1`, Bootstrap `7.1.1` |
| **Tracking** | Google Tag Manager |
| **Email Disclosed** | `info@networkwalks.com` |
| **Protocol Behavior** | HTTP → HTTPS 301 redirect (HSTS not observed) |
| **Cookies** | `__wpdm_client` (HttpOnly, Secure) |
| **Uncommon Headers** | `permissions-policy`, `x-redirect-by`, `upgrade`, `referrer-policy`, `x-endurance-cache-level`, `x-nginx-cache` |
| **Country** | United States (US) |

**Adversary Risk Analysis:**
- **WordPress version `7.1.1` fully disclosed** via `MetaGenerator` tag — enables direct CVE enumeration against this specific release. An attacker would immediately query WPScan vulnerability databases for known exploits.
- **WordPress Download Manager `3.3.58`** disclosed — plugin version leakage expands the attack surface to plugin-specific vulnerabilities (path traversal, arbitrary file upload, authentication bypass).
- **jQuery `3.7.1`** — while relatively current, version disclosure assists in targeted XSS payload crafting.
- **Email address `info@networkwalks.com`** exposed — provides a pivot point for phishing, social engineering, and credential stuffing.
- **`x-nginx-cache: WordPress`** header reveals the caching layer architecture, informing cache poisoning strategies.
- **HSTS header absent** — leaves the HTTPS redirect vulnerable to SSL stripping attacks (e.g., `sslstrip`).

**Screenshot:**
![WhatWeb Results](./PM1/Images/Whatweb%20Results.png)

---

### 1.3 Forward DNS Resolution

**Command Executed:**
```bash
nslookup networkwalks.com
```

**Key Findings:**

| Attribute | Value |
| :--- | :--- |
| **DNS Server Queried** | `8.8.8.8` (Google Public DNS) |
| **Response Type** | Non-authoritative answer |
| **Resolved Address** | `192.232.216.135` |

**Adversary Risk Analysis:**
- **Single A record** — no round-robin DNS or CDN distribution detected, suggesting a single-origin hosting architecture. The server at `192.232.216.135` is the sole ingress point and a single point of failure.
- **Non-authoritative response** confirms resolution via recursive resolver cache rather than direct authoritative query — consistent with standard public DNS behavior.
- The resolved IP (`192.232.216.135`) directly maps to the HostGator shared hosting infrastructure, indicating no CDN (Cloudflare, Akamai, etc.) fronting the origin.

**Screenshot:**
![nslookup Results](./PM1/Images/nslookup%20Results.png)

---

### 1.4 HTTP Response Header & Banner Inspection

**Command Executed:**
```bash
curl -I https://networkwalks.com
```

**Raw Response:**
```text
HTTP/2 200
permissions-policy: private-state-token-redemption=(self "https://www.google.com" ...)
link: <https://networkwalks.com/wp-json/>; rel="https://api.w.org/"
      <https://networkwalks.com/wp-json/wp/v2/pages/53>; rel="alternate"; type="application/json"
      <https://networkwalks.com/>; rel=shortlink
set-cookie: __wpdm_client=b1d37e8656f0d707d3f1d1a6fb933ac5; path=/; domain=networkwalks.com; secure; HttpOnly
referrer-policy: no-referrer-when-downgrade
x-endurance-cache-level: 0
x-nginx-cache: WordPress
content-type: text/html; charset=UTF-8
server: Apache
```

**Key Findings:**

| Header | Value | Security Implication |
| :--- | :--- | :--- |
| `server` | `Apache` | Server software disclosed; version not appended (partial mitigation) |
| `link` | `/wp-json/` | WordPress REST API endpoint publicly accessible |
| `link` | `/wp-json/wp/v2/pages/53` | Specific page ID exposed via API |
| `x-nginx-cache` | `WordPress` | Nginx reverse proxy/cache layer revealed |
| `x-endurance-cache-level` | `0` | Endurance International Group (EIG/HostGator) infrastructure fingerprint |
| `referrer-policy` | `no-referrer-when-downgrade` | Referrer data leaks on HTTPS→HTTP transitions |
| `permissions-policy` | `private-state-token-*` | Token redemption scope configured for Google/Cloudflare/hCaptcha |
| **Missing: `X-Content-Type-Options`** | — | Vulnerable to MIME-type sniffing attacks |
| **Missing: `X-Frame-Options`** | — | Susceptible to clickjacking attacks |
| **Missing: `Strict-Transport-Security`** | — | No HSTS; vulnerable to SSL stripping |
| **Missing: `Content-Security-Policy`** | — | No CSP; increased XSS attack surface |

**Adversary Risk Analysis:**
- **WordPress REST API (`/wp-json/`)** publicly accessible — enables unauthenticated user enumeration (`/wp-json/wp/v2/users/`), post/page content extraction, and plugin endpoint probing.
- **Critical security headers absent** (`X-Frame-Options`, `X-Content-Type-Options`, `Strict-Transport-Security`, `Content-Security-Policy`) — the application lacks standard browser-side exploit mitigations.
- **`x-endurance-cache-level: 0`** confirms hosting on Endurance International Group infrastructure (parent company of HostGator), providing infrastructure attribution.

**Screenshot:**
![curl -I Results](./PM1/Images/curl%20-I%20Results.png)

---

### 1.5 Web Application Firewall (WAF) Detection

**Command Executed:**
```bash
wafw00f networkwalks.com
```

**Key Findings:**

| Attribute | Value |
| :--- | :--- |
| **WAFW00F Version** | `v2.4.2` |
| **Target Inspected** | `https://networkwalks.com` |
| **WAF Detected** | ✅ **ModSecurity** (SpiderLabs / Trustwave) |
| **Detection Requests** | 2 |

**Adversary Risk Analysis:**
- **ModSecurity WAF confirmed** — the OWASP Core Rule Set (CRS) is likely deployed, providing baseline protection against SQL injection, XSS, and command injection payloads.
- **WAF identity disclosed** — knowing the specific WAF product (ModSecurity) allows an attacker to research known bypass techniques, rule evasion patterns (encoding tricks, chunked transfer, parameter pollution), and CRS version-specific gaps.
- **Perimeter defense is present but not opaque** — a well-configured WAF would ideally not reveal its identity. Detection in only 2 requests indicates the WAF's fingerprint is strong and easily identifiable.

**Screenshot:**
![wafw00f Results](./PM1/Images/wafw00f%20Results.png)

---

### 1.6 DNS Zone & Service Record Enumeration

**Command Executed:**
```bash
dnsrecon -d networkwalks.com
```

**Key Findings:**

| Record Type | Name / Service | Value | IP Address |
| :---: | :--- | :--- | :--- |
| **SOA** | `ns6135.hostgator.com` | — | `50.87.144.87` |
| **NS** | `ns6135.hostgator.com` | — | `50.87.144.87` |
| **NS** | `ns6136.hostgator.com` | — | `192.232.216.131` |
| **A** | `networkwalks.com` | — | `192.232.216.135` |
| **MX** | `mail.networkwalks.com` | Priority: default | `192.232.216.135` |
| **TXT** | `networkwalks.com` | `google-site-verification=rr04eRmqHoWY3Xe...` | — |
| **TXT (SPF)** | `networkwalks.com` | `v=spf1 +a +mx +ip4:50.87.144.87 +include:websitewelcome.com ~all` | — |
| **SRV** | `_autodiscover._tcp` | `cpanelemaildiscovery.cpanel.net` | `184.94.203.14`, `.11`, `.15`, `.9`; `184.94.204.9`, `.11`, `.14`, `.15` |

**BIND Version Disclosure:**

| Name Server | BIND Version |
| :--- | :--- |
| `192.232.216.131` (ns6136) | `9.16.23-RH` |
| `50.87.144.87` (ns6135) | `9.16.23-RH` |

**DNSSEC Status:** ❌ No DNSSEC response — zone is unsigned.

**Adversary Risk Analysis:**
- **BIND version `9.16.23-RH` disclosed on both nameservers** — direct CVE lookup is possible. BIND 9.16.x has known vulnerabilities (e.g., CVE-2022-2795, CVE-2022-3094) depending on exact patch level.
- **MX record points to same IP as web server** (`192.232.216.135`) — email and web services are co-hosted. Compromise of one service exposes the other. Mail server compromise enables business email interception.
- **SPF record uses `~all` (softfail)** instead of `-all` (hardfail) — emails failing SPF checks are not hard-rejected, enabling spoofed emails to potentially reach inboxes. No DMARC record was discovered, further weakening email authentication.
- **cPanel autodiscovery SRV records exposed** — confirms the hosting control panel is cPanel, expanding the attack surface to cPanel-specific vulnerabilities and the `/cpanel`, `/webmail`, `/whm` login portals.
- **8 SRV records** across two `/24` ranges (`184.94.203.x`, `184.94.204.x`) reveal cPanel infrastructure IPs that could be targeted for lateral enumeration.

**Screenshot:**
![dnsrecon Results](./PM1/Images/dnsrecon%20Results.png)

---

## 🖧 Phase 2: Internal Subnet Discovery & Host Enumeration

**Target:** Local Subnet / Private Lab Environment
**Objective:** Identify the local network topology, enumerate live hosts via ping sweep, catalog IP and MAC addresses, and determine network interface card (NIC) vendor information.

---

### 2.1 Local Interface & Subnet Identification

**Command Executed:**
```bash
ifconfig
```

**Key Findings:**

| Interface | IPv4 Address | Netmask | Broadcast | MAC Address | MTU |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `eth0` | `10.0.0.2` | `255.255.255.0` | `10.0.0.255` | `08:00:27:5a:87:bc` | 1500 |
| `lo` | `127.0.0.1` | `255.0.0.0` | — | — | 65536 |

- **Assessment platform:** Kali Linux 2026.2 (VirtualBox AMD64)
- **Active interface:** `eth0` on subnet `10.0.0.0/24`
- **IPv6 link-local:** `fe80::304f:6f0e:b028:5d8f`
- **NIC vendor (OUI `08:00:27`):** Oracle VirtualBox virtual NIC

> **Note:** The host discovery scan was executed against the `192.168.1.0/24` subnet (the target lab network), which is reachable from the assessment platform via the lab routing configuration.

**Screenshot:**
![ifconfig Output](./PM5/ifconfig.png)

---

### 2.2 Subnet Ping Sweep & Host Discovery

**Command Executed (via Zenmap GUI):**
```bash
nmap -sn 192.168.1.0/24
```

**Scan Parameters:**
- **Scan Type:** Ping Sweep (ICMP Echo + ARP on local subnet)
- **Target Range:** `192.168.1.0/24` (256 addresses)
- **Purpose:** Identify all live, responding hosts without port scanning

---

### 2.3 Live Host Inventory

The following **11 live hosts** responded to the ping sweep across the `192.168.1.0/24` subnet:

| Host # | IP Address | MAC Address | OUI / Vendor Lookup |
| :---: | :--- | :--- | :--- |
| 1 | `192.168.1.1` | `CC:B0:71:44:B0:F8` | Likely gateway/router |
| 2 | `192.168.1.2` | `FC:9F:FD:17:D7:2A` | Network infrastructure device |
| 3 | `192.168.1.5` | `4A:3A:43:23:33:D0` | Locally administered (randomized MAC) |
| 4 | `192.168.1.6` | `5A:C7:A9:DB:8E:FC` | Locally administered (randomized MAC) |
| 5 | `192.168.1.7` | `7A:0B:1A:F1:E3:44` | Locally administered (randomized MAC) |
| 6 | `192.168.1.8` | `4C:C3:82:AB:B2:BC` | Identified NIC vendor |
| 7 | `192.168.1.12` | `A4:40:27:FF:94:18` | Identified NIC vendor |
| 8 | `192.168.1.13` | `36:A4:09:8C:A7:4D` | Locally administered (randomized MAC) |
| 9 | `192.168.1.16` | `40:C2:BA:82:46:64` | Identified NIC vendor |
| 10 | `192.168.1.19` | `26:83:7A:52:80:92` | Locally administered (randomized MAC) |
| 11 | `192.168.1.20` | `8C:55:4A:88:D2:EA` | Identified NIC vendor |

> **Observation:** Multiple hosts (`192.168.1.5`, `.6`, `.7`, `.13`, `.19`) exhibit **locally administered MAC addresses** (second hex nibble is `2`, `6`, `A`, or `E`), indicating MAC address randomization is active — a common privacy feature on modern mobile devices (iOS, Android, Windows 11).

**Adversary Implications:**
- **11 live hosts** represent the active attack surface within this subnet segment.
- MAC randomization complicates persistent device tracking, but does not prevent service-level enumeration in subsequent phases.
- Non-contiguous IP allocation (`1, 2, 5, 6, 7, 8, 12, 13, 16, 19, 20`) suggests DHCP assignment rather than static allocation — the DHCP lease table on `192.168.1.1` (presumed gateway) would be a high-value target for complete host mapping.

---

### 2.4 Zenmap Network Topology

Zenmap's radial topology visualization maps the discovered hosts relative to the scanning node (`localhost`), confirming network reachability and one-hop adjacency for all 11 hosts:

![Zenmap Topology](./PM5/.png)

- **Topology Type:** Star/Radial — all hosts are one hop from the scanner, confirming flat Layer 2 network (no inter-VLAN routing observed).
- **Central Node:** `localhost` (scanning host)
- **Perimeter Nodes:** All 11 discovered hosts arranged in radial distribution.
- **Implication:** Flat network architecture means any compromised host has direct Layer 2 adjacency to all other hosts — enabling ARP spoofing, lateral movement, and broadcast-domain attacks without routing constraints.

---

## 🎯 Findings, Risk Assessment & Remediation Matrix

| Finding ID | Exposure / Observation | Real-World Risk | Severity | Recommended Remediation |
| :---: | :--- | :--- | :---: | :--- |
| **SEC-01** | **Exposed REST API Endpoints**<br>`/wp-json/wp/v2/` reachable | Unauthenticated enumeration of valid usernames and site structure. | 🟡 **Medium** | Restrict unauthenticated access to `/wp-json/wp/v2/users` via security plugin or `functions.php` filter. |
| **SEC-02** | **Permissive SPF Policy (`~all`)**<br>No DMARC record identified | Enables domain spoofing and phishing attacks targeting brand reputation. | 🟡 **Medium** | Enforce hardfail (`-all`) in SPF TXT record and deploy a DMARC policy starting at `p=quarantine`. |
| **SEC-03** | **Missing Browser Hardening Headers**<br>No HSTS, CSP, or `X-Frame-Options` | Increases susceptibility to clickjacking, MIME sniffing, and SSL stripping. | 🟡 **Medium** | Deploy `Strict-Transport-Security`, `Content-Security-Policy`, and `X-Frame-Options` in `.htaccess` or reverse proxy. |
| **SEC-04** | **Software Version Leakage**<br>WP `7.1.1`, WAF vendor, BIND `9.16.23` | Facilitates targeted exploit research and custom payload tuning for WAF bypass. | 🟢 **Low** | Suppress `wp_generator` meta tags, configure BIND `version "not disclosed";`, and mask server headers. |
| **SEC-05** | **Flat Internal Subnet Architecture**<br>11 live adjacent hosts on `/24` | Lack of Layer 2 isolation allows unrestricted ARP spoofing and lateral movement. | 🟡 **Medium** | Segment sensitive workstations and servers into distinct VLANs with restrictive inter-VLAN ACLs. |
| **SEC-06** | **Unauthenticated Ping Sweep Visibility**<br>All internal lab hosts respond to ICMP/ARP | Aids malicious actors in rapid network mapping and target identification. | 🟢 **Low** | Restrict ICMP response at the host firewall level where operational monitoring allows. |
---

## 📁 Artifact & Evidence Repository

### Phase 1 — External Reconnaissance (`./PM1/`)

| # | Artifact | Type | Path |
| :---: | :--- | :--- | :--- |
| 1 | WHOIS raw output | Text log | [`Whois Results.txt`](./PM1/Output%20.txt/Whois%20Results.txt) |
| 2 | WHOIS terminal screenshot | Screenshot | [`Whois Results.png`](./PM1/Images/Whois%20Results.png) |
| 3 | WhatWeb raw output | Text log | [`Whatweb Results.txt`](./PM1/Output%20.txt/Whatweb%20Results.txt) |
| 4 | WhatWeb terminal screenshot | Screenshot | [`Whatweb Results.png`](./PM1/Images/Whatweb%20Results.png) |
| 5 | nslookup raw output | Text log | [`nslookup Results.txt`](./PM1/Output%20.txt/nslookup%20Results.txt) |
| 6 | nslookup terminal screenshot | Screenshot | [`nslookup Results.png`](./PM1/Images/nslookup%20Results.png) |
| 7 | curl -I raw output | Text log | [`curl -I Results.txt`](./PM1/Output%20.txt/curl%20-I%20Results.txt) |
| 8 | curl -I terminal screenshot | Screenshot | [`curl -I Results.png`](./PM1/Images/curl%20-I%20Results.png) |
| 9 | wafw00f raw output | Text log | [`wafw00f Results.txt`](./PM1/Output%20.txt/wafw00f%20Results.txt) |
| 10 | wafw00f terminal screenshot | Screenshot | [`wafw00f Results.png`](./PM1/Images/wafw00f%20Results.png) |
| 11 | dnsrecon raw output | Text log | [`dnsrecon Results.txt`](./PM1/Output%20.txt/dnsrecon%20Results.txt) |
| 12 | dnsrecon terminal screenshot | Screenshot | [`dnsrecon Results.png`](./PM1/Images/dnsrecon%20Results.png) |

### Phase 2 — Internal Network Discovery (`./PM5/`)

| # | Artifact | Type | Path |
| :---: | :--- | :--- | :--- |
| 13 | ifconfig terminal screenshot | Screenshot | [`ifconfig.png`](./PM5/ifconfig.png) |
| 14 | IP and MAC address inventory | Text log | [`IP and MAC Address List.txt`](./PM5/IP%20and%20MAC%20Address%20List.txt) |
| 15 | Zenmap radial topology diagram | Image (PNG) | [`Topology.png`](./PM5/.png) |
| 16 | Zenmap topology export | PDF | [`Topology.pdf`](./PM5/.pdf) |

---

## 👤 Author

**Ali Abbas Qazi**

*Lead Pentester / Security Analyst*

[![LinkedIn](https://img.shields.io/badge/LinkedIn-ali--abbas--qazi-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/ali-abbas-qazi/)
[![GitHub](https://img.shields.io/badge/GitHub-Ali--Abbas--Qazi-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Ali-Abbas-Qazi)

---

<p align="center"><sub>This report was generated as part of a structured penetration testing and security assessment engagement. All findings are subject to the scope and authorization constraints defined at the outset of the engagement. © 2026 Ali Abbas Qazi. All rights reserved.</sub></p>
