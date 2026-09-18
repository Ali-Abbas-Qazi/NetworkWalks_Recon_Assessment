# Penetration Testing Report: Reconnaissance and Network Discovery

Attack surface enumeration for networkwalks.com and host discovery on a private network

![Status](https://img.shields.io/badge/Status-Completed-brightgreen?style=for-the-badge)
![Phases](https://img.shields.io/badge/Phases-1_Recon_%7C_2_Discovery-blue?style=for-the-badge)
![Testing](https://img.shields.io/badge/Testing-Non--intrusive-orange?style=for-the-badge)

| Field | Detail |
| :--- | :--- |
| Report title | Reconnaissance and Network Discovery Assessment |
| Version | 1.0 |
| Author | Ali Abbas Qazi, Cybersecurity Student |
| Client | Networkwalks (written permission obtained for the external target) |
| External target | `networkwalks.com` |
| Internal target | Private network `192.168.1.0/24`, owned by the assessor |
| Engagement type | Non-intrusive reconnaissance and host discovery. No exploitation. |
| Phases covered | Phase 1: Reconnaissance and footprinting. Phase 2: Scanning and network discovery. |
| Testing date | September 2026 |
| Assessment platform | Kali Linux 2026.2 (VirtualBox, AMD64) for Phase 1; Windows 11 Host (CMD & Zenmap) for Phase 2 |
| Method references | PTES (intelligence gathering), NIST SP 800-115 (discovery techniques) |

> Legal and ethical notice: every activity in this report was performed against a system with written permission from its owner, or against a network owned by the assessor. The material is for defensive improvement and education. Repeating these techniques against systems without explicit written consent may violate laws such as the Computer Fraud and Abuse Act (US) and the Computer Misuse Act (UK).

## Contents

1. [Executive summary](#1-executive-summary)
2. [Scope, authorization and rules of engagement](#2-scope-authorization-and-rules-of-engagement)
3. [Methodology and severity rating](#3-methodology-and-severity-rating)
4. [Phase 1: External reconnaissance and footprinting](#4-phase-1-external-reconnaissance-and-footprinting)
5. [Phase 2: Scanning and network discovery](#5-phase-2-scanning-and-network-discovery)
6. [Findings and remediation](#6-findings-and-remediation)
7. [Limitations](#7-limitations)
8. [Conclusion](#8-conclusion)
9. [Appendix A: Follow-up checks](#appendix-a-follow-up-checks)
10. [Appendix B: Evidence repository](#appendix-b-evidence-repository)

---

## 1. Executive summary

This assessment profiled the public footprint of `networkwalks.com` and mapped the live hosts on a private `192.168.1.0/24` network. Both activities were limited to reconnaissance and host discovery. Nothing was exploited, no credentials were tested and no ports were scanned, so every finding below is an exposure observation and not a confirmed vulnerability.

The website is a WordPress site on shared hosting behind a ModSecurity WAF. Its weaknesses are in configuration and disclosure. Email authentication looks incomplete, common browser security headers are missing, and software versions are visible to anyone who asks. The private network holds 11 devices in one subnet, including IoT-class hardware next to personal devices.

| ID | Finding | Severity | Status |
| :---: | :--- | :---: | :--- |
| SEC-01 | WordPress REST API advertised | Low | User listing not tested |
| SEC-02 | SPF softfail, DMARC not verified | Medium (provisional) | Partly verified |
| SEC-03 | Browser security headers absent | Low | Observed on a HEAD request |
| SEC-04 | Software versions disclosed | Low | Tool-reported, not validated |
| SEC-05 | IoT-class and personal devices share one segment | Low | Inferred |
| SEC-06 | Hosts discoverable by ARP sweep | Informational | Observed |

Recommended first steps:

1. Check for a DMARC record and publish an enforced policy (SEC-02).
2. Add HSTS and the other missing response headers (SEC-03).
3. Move IoT and camera devices to an isolated network and identify every device on the subnet (SEC-05).

---

## 2. Scope, authorization and rules of engagement

| Item | Detail |
| :--- | :--- |
| In scope, external | `networkwalks.com` (web server, DNS records, WHOIS data) |
| In scope, internal | `192.168.1.0/24`, host discovery only |
| Authorization, external | Written permission from Networkwalks, the owner of the target |
| Authorization, internal | Network owned and operated by the assessor |
| Out of scope | Third-party systems that appeared in results: cPanel autodiscovery hosts, Google services, and other tenants on the shared hosting server. These addresses were recorded and not probed. |
| Not performed | Port scanning, service enumeration, vulnerability scanning, brute forcing, fuzzing, exploitation, authenticated testing, denial of service |

Traffic to the target stayed small: one request per web tool run, two requests from wafw00f, and the standard dnsrecon record queries.

---

## 3. Methodology and severity rating

The work moved outside in. Phase 1 gathered what is visible about the domain from the internet using Kali Linux. Phase 2 identified live hosts on a private network using Zenmap executed natively on a Windows host machine. The table shows which tools only read third-party data and which ones send traffic to the target.

| Tool | Talks to | Execution Platform | Classification |
| :--- | :--- | :--- | :--- |
| `whois` | Registry and registrar WHOIS servers | Kali Linux | Passive |
| `nslookup` | Google Public DNS (`8.8.8.8`) | Kali Linux | Passive |
| `dnsrecon` | The domain's authoritative name servers | Kali Linux | Active (DNS) |
| `whatweb` | Target web server | Kali Linux | Active (HTTP) |
| `curl -I` | Target web server | Kali Linux | Active (single HEAD request) |
| `wafw00f` | Target web server | Kali Linux | Active (2 requests) |
| `ipconfig` | Local Windows OS | Windows Host | Local |
| `nmap -sn` (Zenmap) | Hosts on the local segment | Windows Host | Active (ARP sweep) |

Severity is likelihood combined with impact. Likelihood is how easily the observation could be used given only what was seen. Impact is the effect on confidentiality, integrity, availability or reputation if it were used. Observations with no direct security effect are labelled Informational. Because nothing was validated, all ratings are provisional.

| | Impact: Low | Impact: Medium | Impact: High |
| :--- | :---: | :---: | :---: |
| Likelihood: High | Medium | High | Critical |
| Likelihood: Medium | Low | Medium | High |
| Likelihood: Low | Informational | Low | Medium |

---

## 4. Phase 1: External reconnaissance and footprinting

Target: `networkwalks.com`

### 4.1 WHOIS domain and registrar data

```bash
whois networkwalks.com
```

| Attribute | Value |
| :--- | :--- |
| Domain name | `NETWORKWALKS.COM` |
| Registry domain ID | `2452319255_DOMAIN_COM-VRSN` |
| Registrar | GoDaddy.com, LLC (IANA ID 146) |
| Creation date | 2019-11-06 |
| Updated date | 2025-11-12 |
| Expiry date | 2027-11-06 |
| Registrant organization | Domains By Proxy, LLC (privacy service active) |
| Registrant location | Tempe, Arizona, US |
| Name servers | `NS6135.HOSTGATOR.COM`, `NS6136.HOSTGATOR.COM` |
| Additional name servers | `NS29.DOMAINCONTROL.COM`, `NS30.DOMAINCONTROL.COM` (listed in WHOIS, not returned by dnsrecon) |
| DNSSEC | Unsigned |
| Lock status | `clientDeleteProhibited`, `clientRenewProhibited`, `clientTransferProhibited`, `clientUpdateProhibited` |

Assessment:

- The privacy service hides the registrant's identity. The registrar, abuse contact, dates and name servers are still public.
- The HostGator name servers identify the DNS and hosting provider.
- The domain is unsigned, so validating resolvers cannot detect forged DNS answers for it. Most domains are unsigned, so this is context and not a defect.
- All four registrar lock statuses are set, which protects against unauthorized transfer, update and deletion.
- The DomainControl name servers appear in WHOIS but not in the live DNS results. They may be left over from earlier DNS hosting. This was not confirmed.

<img width="1380" height="864" alt="Whois Results" src="https://github.com/user-attachments/assets/12bfb210-1c86-4c2c-ab7d-37749bff4808" />


### 4.2 Web application fingerprinting

```bash
whatweb networkwalks.com
```

| Attribute | Value |
| :--- | :--- |
| Resolved IP | `192.232.216.135` |
| HTTP server | Apache |
| CMS | WordPress `7.1.1` |
| CMS plugin | WordPress Download Manager `3.3.58` |
| JavaScript libraries | jQuery `3.7.1`, Bootstrap `7.1.1` (see note) |
| Tracking | Google Tag Manager |
| Email address | `info@networkwalks.com` |
| Protocol behavior | HTTP redirects to HTTPS with a 301 |
| Cookies | `__wpdm_client` (HttpOnly, Secure) |
| Uncommon headers | `permissions-policy`, `x-redirect-by`, `upgrade`, `referrer-policy`, `x-endurance-cache-level`, `x-nginx-cache` |
| Country | United States |

Assessment:

- The WordPress and plugin versions come from the generator meta tag. Anyone can use them to look up advisories for those exact releases. A version match gives candidates to check and does not prove the site is vulnerable (see SEC-04).
- The Bootstrap value should not be trusted. It is identical to the WordPress version, and WordPress appends its own version number to the asset URLs it loads, which WhatWeb can misread as a library version. It is excluded from the findings.
- jQuery 3.7.1 is a current release line and needs no action.
- `info@networkwalks.com` is a published contact address. It is worth knowing about for phishing awareness and is not a vulnerability.
- The session cookie has the Secure and HttpOnly flags, which is correct.

<img width="1380" height="864" alt="Whatweb Results" src="https://github.com/user-attachments/assets/e565cef2-4dd0-4f49-bd9c-a45dd50100bb" />


### 4.3 Forward DNS resolution

```bash
nslookup networkwalks.com
```

| Attribute | Value |
| :--- | :--- |
| DNS server queried | `8.8.8.8` (Google Public DNS) |
| Response type | Non-authoritative answer |
| Resolved address | `192.232.216.135` |

Assessment:

- The domain resolves to one address. There is no sign of a CDN or a load-balanced set of addresses, so visitors and scanners reach the origin server directly.
- The address fits the HostGator and Endurance fingerprints seen in section 4.4. Ownership of the IP block was not checked separately.
- Shared hosting usually puts several sites on one address. A reverse IP lookup would show them. That was not run because those sites are out of scope.

<img width="1380" height="864" alt="nslookup Results" src="https://github.com/user-attachments/assets/36b6a5c2-dac9-4f28-b578-8e4dbf1641fc" />


### 4.4 HTTP response headers

```bash
curl -I [https://networkwalks.com](https://networkwalks.com)
```

```text
HTTP/2 200
permissions-policy: private-state-token-redemption=(self "[https://www.google.com](https://www.google.com)" ...)
link: [https://networkwalks.com/wp-json/](https://networkwalks.com/wp-json/); rel="[https://api.w.org/](https://api.w.org/)"
      [https://networkwalks.com/wp-json/wp/v2/pages/53](https://networkwalks.com/wp-json/wp/v2/pages/53); rel="alternate"; type="application/json"
      [https://networkwalks.com/](https://networkwalks.com/); rel=shortlink
set-cookie: __wpdm_client=b1d37e8656f0d707d3f1d1a6fb933ac5; path=/; domain=networkwalks.com; secure; HttpOnly
referrer-policy: no-referrer-when-downgrade
x-endurance-cache-level: 0
x-nginx-cache: WordPress
content-type: text/html; charset=UTF-8
server: Apache
```

| Header | Value | Note |
| :--- | :--- | :--- |
| `server` | `Apache` | Software named, no version number |
| `link` | `/wp-json/`, `/wp-json/wp/v2/pages/53` | WordPress REST API advertised |
| `x-nginx-cache` | `WordPress` | An nginx cache sits in front of Apache |
| `x-endurance-cache-level` | `0` | Consistent with Endurance International Group hosting (HostGator's parent company) |
| `referrer-policy` | `no-referrer-when-downgrade` | Sends the full page URL to other HTTPS sites and withholds it only when leaving for plain HTTP |
| `permissions-policy` | `private-state-token-*` | Allows Google, reCAPTCHA, Cloudflare and hCaptcha origins |
| `set-cookie` | `__wpdm_client` with `secure; HttpOnly` | Flags set correctly |
| Missing | `Strict-Transport-Security` | No HSTS |
| Missing | `Content-Security-Policy` | No CSP |
| Missing | `X-Frame-Options` | No framing restriction |
| Missing | `X-Content-Type-Options` | No `nosniff` |

Assessment:

- The `Link` header shows the REST API root. This is standard WordPress. Whether the API lists user accounts to anonymous visitors was not tested (SEC-01).
- Four common security headers are absent (SEC-03). `curl -I` sends a HEAD request, and some servers add headers only to GET responses, so the result should be confirmed with a GET request (Appendix A).
- The referrer policy is not a downgrade-only leak. It exposes the full URL, including any query string, to third-party HTTPS sites. `strict-origin-when-cross-origin` is a safer setting.

<img width="1380" height="864" alt="curl -I Results" src="https://github.com/user-attachments/assets/d3692563-4a58-40f0-9d23-e13efb7a3341" />


### 4.5 Web application firewall detection

```bash
wafw00f networkwalks.com
```

| Attribute | Value |
| :--- | :--- |
| wafw00f version | `v2.4.2` |
| Target inspected | `https://networkwalks.com` |
| WAF detected | ModSecurity (SpiderLabs / Trustwave) |
| Requests sent | 2 |

Assessment:

- A WAF is a positive control. The site is not exposed to the internet without a filtering layer.
- WAF products are not expected to hide their identity, so being identified is not a weakness. It does tell an attacker which bypass techniques to research.
- The ruleset (for example the OWASP Core Rule Set), its version and its tuning are unknown. wafw00f fingerprints are heuristic, and the ModSecurity result was not cross-checked with a second method.

<img width="1380" height="864" alt="wafw00f Results" src="https://github.com/user-attachments/assets/d9e90d91-1552-4bb6-af05-59e432218569" />


### 4.6 DNS record enumeration

```bash
dnsrecon -d networkwalks.com
```

| Record | Name or service | Value | IP address |
| :---: | :--- | :--- | :--- |
| SOA | `ns6135.hostgator.com` | | `50.87.144.87` |
| NS | `ns6135.hostgator.com` | | `50.87.144.87` |
| NS | `ns6136.hostgator.com` | | `192.232.216.131` |
| A | `networkwalks.com` | | `192.232.216.135` |
| MX | `mail.networkwalks.com` | Priority: default | `192.232.216.135` |
| TXT | `networkwalks.com` | `google-site-verification=rr04eRmqHoWY3Xe...` | |
| TXT (SPF) | `networkwalks.com` | `v=spf1 +a +mx +ip4:50.87.144.87 +include:websitewelcome.com ~all` | |
| SRV | `_autodiscover._tcp` | `cpanelemaildiscovery.cpanel.net` (third party) | `184.94.203.14`, `.11`, `.15`, `.9`; `184.94.204.9`, `.11`, `.14`, `.15` |

BIND version query results:

| Name server | BIND version |
| :--- | :--- |
| `192.232.216.131` (ns6136) | `9.16.23-RH` |
| `50.87.144.87` (ns6135) | `9.16.23-RH` |

DNSSEC: no response to the DNSSEC query, consistent with the unsigned zone in section 4.1.

Assessment:

- Both name servers report BIND `9.16.23-RH`. The `-RH` suffix marks a Red Hat packaged build. Red Hat backports security fixes without changing the upstream version number, so matching this string against upstream CVE lists overstates the exposure (SEC-04). These name servers belong to the hosting provider.
- The MX record points to the same address as the web server, so web and mail share one host. This is normal on shared hosting, and one compromise would affect both.
- The SPF record ends in `~all` (softfail). Mail from unlisted senders is marked suspicious and not rejected. dnsrecon's default run does not query `_dmarc.networkwalks.com` or any DKIM selector, so the DMARC and DKIM state is unknown (SEC-02).
- The `_autodiscover._tcp` SRV records point to cPanel's own autodiscovery service, which is third-party infrastructure. They show that email for this domain is managed through cPanel. The eight addresses belong to cPanel and are out of scope.
- The `google-site-verification` TXT record shows the domain has been verified with a Google service. It is informational.

<img width="1380" height="864" alt="dnsrecon Results" src="https://github.com/user-attachments/assets/da3c7094-6c79-46a4-aa83-70cb312b878a" />


---

## 5. Phase 2: Scanning and network discovery

Target: private network `192.168.1.0/24`

### 5.1 Host interface and target subnet

```cmd
ipconfig
```

The host interface and network assignment were identified using the Windows Command Prompt on the scanning machine:

| Parameter | Value |
| :--- | :--- |
| Assessment platform | Windows 11 (Physical Workstation) |
| Active interface | Wireless LAN / Ethernet Adapter |
| Local IPv4 address | `192.168.1.x` (Assigned via local DHCP) |
| Subnet mask | `255.255.255.0` (`/24`) |
| Default gateway | `192.168.1.1` |
| Target scan scope | `192.168.1.0/24` |

Assessment:

- The network discovery phase was conducted directly from the native Windows host operating system rather than from inside a NAT-isolated virtual machine.
- Operating directly on the native host interface placed Zenmap within the same physical Layer 2 broadcast domain (`192.168.1.0/24`).
- This direct attachment allowed Nmap to issue raw ARP requests across the local segment, enabling full MAC address extraction and hardware vendor profiling without being obscured by hypervisor virtual routing.

<img width="1380" height="864" alt="ifconfig" src="https://github.com/user-attachments/assets/ade1fd75-a8a7-4f2e-ad0b-b67a69166d11" />


### 5.2 Host discovery scan

```bash
nmap -sn 192.168.1.0/24
```

The scan was executed through the Zenmap GUI on Windows using the default **Ping scan** profile.

| Parameter | Value |
| :--- | :--- |
| Interface platform | Zenmap GUI (Windows) |
| Scan type | Host discovery only (`-sn`), no port scan |
| Target range | `192.168.1.0/24` (256 addresses) |
| Result | 11 hosts active |

On a local Ethernet segment, Nmap executed with administrator privileges uses ARP requests for discovery. Every active host responds directly at Layer 2, which is why each result returns an accurate MAC address and hardware vendor even when individual operating system firewalls are configured to drop ICMP echo requests.

### 5.3 Live host inventory

The last three octets of each MAC address are masked (`XX:XX:XX`). The first three (the IEEE OUI) stay visible so the vendor and MAC randomization can be identified. Vendor names come from the IEEE OUI registry. An OUI names the maker of the network chip or module, not the finished product, so the device roles are educated guesses and were not confirmed.

| # | IP address | MAC address | Address type | OUI vendor | Likely role |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 1 | `192.168.1.1` | `CC:B0:71:XX:XX:XX` | Universal | Fiberhome | Gateway or router (lowest address, router vendor) |
| 2 | `192.168.1.2` | `FC:9F:FD:XX:XX:XX` | Universal | Hikvision | IP camera or recorder |
| 3 | `192.168.1.5` | `4A:3A:43:XX:XX:XX` | Randomized | Not applicable | Phone, tablet or laptop |
| 4 | `192.168.1.6` | `5A:C7:A9:XX:XX:XX` | Randomized | Not applicable | Phone, tablet or laptop |
| 5 | `192.168.1.7` | `7A:0B:1A:XX:XX:XX` | Randomized | Not applicable | Phone, tablet or laptop |
| 6 | `192.168.1.8` | `4C:C3:82:XX:XX:XX` | Universal | Espressif | ESP32 or ESP8266 based IoT device |
| 7 | `192.168.1.12` | `A4:40:27:XX:XX:XX` | Universal | ZTE | Router, extender or phone |
| 8 | `192.168.1.13` | `36:A4:09:XX:XX:XX` | Randomized | Not applicable | Phone, tablet or laptop |
| 9 | `192.168.1.16` | `40:C2:BA:XX:XX:XX` | Universal | Compal | Laptop or other Compal-built hardware |
| 10 | `192.168.1.19` | `26:83:7A:XX:XX:XX` | Randomized | Not applicable | Phone, tablet or laptop |
| 11 | `192.168.1.20` | `8C:55:4A:XX:XX:XX` | Universal | Intel | PC or laptop |

Assessment:

- Five hosts (`.5`, `.6`, `.7`, `.13`, `.19`) use locally administered MAC addresses (the second hex digit of the first octet is 2, 6, A or E). This is MAC randomization, common on modern phones and laptops. It hinders long-term tracking of those devices and does not stop them from being found on the network.
- Two hosts stand out. `.2` carries a Hikvision OUI and `.8` an Espressif OUI, which points to IoT-class devices (see SEC-05).
- The addresses (`1, 2, 5, 6, 7, 8, 12, 13, 16, 19, 20`) are not contiguous, which is consistent with DHCP assignment. The router's lease table would confirm it and would give hostnames for every device.

### 5.4 Zenmap topology

<img width="503" height="441" alt="png" src="https://github.com/user-attachments/assets/9feebc83-4c16-4ffd-94e6-91e1e6e3f808" />


- Zenmap draws a radial graph with the scanning host (`localhost`, the Windows workstation) at the centre and the 11 hosts around it.
- A ping scan collects no traceroute data, so Zenmap draws every host as directly attached to the scanner. The drawing is a display default and is not evidence about hop count or physical segmentation.
- The evidence for shared Layer 2 adjacency is the direct ARP and MAC responses obtained in section 5.3.

---

## 6. Findings and remediation

Ratings follow the matrix in section 3. Findings are observations from reconnaissance and host discovery. None were confirmed by exploitation.

### SEC-01: WordPress REST API advertised

| Field | Detail |
| :--- | :--- |
| Severity | Low |
| Status | Endpoint advertised (observed). User listing not tested. |
| Evidence | Section 4.4, `Link` header |

The REST API is default WordPress behavior. If `/wp-json/wp/v2/users` answers anonymous requests, it lists usernames, which narrows a password-guessing attack.

Recommendation: send one request to the users endpoint (Appendix A). If it returns accounts, block that route for unauthenticated visitors with a security plugin or a `rest_endpoints` filter, and confirm login rate limiting is on.

### SEC-02: SPF softfail, DMARC not verified

| Field | Detail |
| :--- | :--- |
| Severity | Medium (provisional) |
| Status | SPF observed. DMARC and DKIM not queried. |
| Evidence | Section 4.6, TXT records |

Without an enforced DMARC policy, receiving servers may accept mail that spoofs `networkwalks.com`. For a business that runs training courses, that is a realistic phishing route. Softfail alone is a normal interim SPF setting. The larger gap is the DMARC record.

Recommendation: check for `_dmarc` (Appendix A). If it is missing, publish `v=DMARC1; p=none` with a reporting address, read the reports to find all legitimate senders, then move to `quarantine` and then `reject`. Switch SPF to `-all` once every sender is listed, and confirm DKIM signing is enabled.

### SEC-03: Browser security headers absent

| Field | Detail |
| :--- | :--- |
| Severity | Low |
| Status | Observed on a HEAD request. Confirm with GET. |
| Evidence | Section 4.4 |

The response has no `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options` or `X-Content-Type-Options` header. Without HSTS, the first plain-HTTP request from a visitor can be intercepted before the redirect to HTTPS. Without a framing restriction, pages can be embedded in another site for clickjacking. Without a CSP, any cross-site scripting flaw has more room to do damage.

Recommendation: add `Strict-Transport-Security: max-age=31536000`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN` (or CSP `frame-ancestors 'self'`) and `Referrer-Policy: strict-origin-when-cross-origin` in `.htaccess` or the hosting panel. Introduce the CSP in report-only mode first, because WordPress plugins often break under a strict policy.

### SEC-04: Software versions disclosed

| Field | Detail |
| :--- | :--- |
| Severity | Low |
| Status | Tool-reported, not validated |
| Evidence | Sections 4.2 and 4.6 |

WordPress `7.1.1` and Download Manager `3.3.58` appear in the generator meta tag. BIND `9.16.23-RH` is returned by both name servers. A visitor can go straight to advisories for those versions. Matching by version gives candidates only, because the BIND build is a Red Hat package with backported fixes and WordPress ships many fixes as minor updates. Actual risk depends on the patch level, which was not checked.

Recommendation: confirm WordPress core, Download Manager and every other plugin are current. Remove the generator tag with `remove_action('wp_head', 'wp_generator');`. The name servers are run by the hosting provider, so hiding the BIND version is a request to them.

### SEC-05: IoT-class and personal devices share one segment

| Field | Detail |
| :--- | :--- |
| Severity | Low |
| Status | Inferred from the host inventory |
| Evidence | Section 5.3 |

The 11 hosts sit in one `/24`. They include an Espressif-based device (`.8`) and a Hikvision-based device (`.2`) alongside phones and PCs. If a low-maintenance IoT device were compromised, it would be on the same broadcast domain as the personal devices and could attempt ARP spoofing or direct connections to them. Whether the router isolates clients from each other was not tested.

Recommendation: place IoT and camera devices on a separate SSID, VLAN or guest network with client isolation. Keep their firmware updated and confirm none is port-forwarded to the internet. Identify `.2` and `.8` from the router's lease table so that every device on the network is accounted for.

### SEC-06: Hosts discoverable by ARP sweep

| Field | Detail |
| :--- | :--- |
| Severity | Informational |
| Status | Observed |
| Evidence | Sections 5.2 and 5.3 |

Any device on the segment can enumerate the others with ARP, and this cannot be switched off on a shared segment because Ethernet and Wi-Fi need ARP to work. Blocking ICMP does not hide a host from an ARP sweep. Segmentation (SEC-05) limits who can see whom. On managed switches, dynamic ARP inspection also helps. No separate action is needed for a home network.

### What is already working

- A ModSecurity WAF sits in front of the website.
- All four registrar lock statuses are set, and WHOIS privacy is on.
- HTTP redirects to HTTPS, and the site serves HTTP/2.
- The Apache banner omits its version, and the session cookie carries the Secure and HttpOnly flags.
- Five of the 11 LAN hosts use randomized MAC addresses.

---

## 7. Limitations

- The results are a single snapshot from one vantage point in September 2026.
- No port scanning, vulnerability scanning or exploitation was done, so version-based observations are unvalidated.
- WhatWeb and wafw00f are signature based and can be wrong, as the Bootstrap value in section 4.2 shows.
- Response headers were read from a HEAD request only.
- DMARC, DKIM and REST API user listing were not checked. Appendix A shows how.
- The LAN sweep sees only devices that answered ARP at the time of the scan. Sleeping or offline devices may be missing. Device roles are inferred from OUI vendors.
- Phase 1 was executed in Kali Linux, whereas Phase 2 discovery was executed on the Windows host.
- Screenshots and raw output files are in the evidence repository. The last three octets of LAN MAC addresses are masked in this report.

---

## 8. Conclusion

The external footprint of `networkwalks.com` is typical for a WordPress site on shared hosting. It has protective controls in place (WAF, registrar locks, HTTPS) and several gaps that are cheap to close: an enforced DMARC policy, four response headers and a hidden generator tag. The private network is small and ordinary, with one item to act on, which is separating IoT-class devices from personal ones. The next step would be to run the checks in Appendix A, then move to port and service scanning under the same authorization.

---

## Appendix A: Follow-up checks

These commands close the gaps listed in section 7. Run them only under the same authorization as the original work.

```bash
# Is a DMARC policy published?
dig +short TXT _dmarc.networkwalks.com

# Current SPF and other TXT records
dig +short TXT networkwalks.com

# Security headers on a normal GET request
curl -s -D - -o /dev/null [https://networkwalks.com](https://networkwalks.com) | grep -iE 'strict-transport|content-security|x-frame|x-content-type|referrer-policy'

# Does the REST API list users? One request only.
curl -s "[https://networkwalks.com/wp-json/wp/v2/users?per_page=1](https://networkwalks.com/wp-json/wp/v2/users?per_page=1)" | head -c 300
```

---

## Appendix B: Evidence repository

### Phase 1: External reconnaissance (`./PM1/`)

| # | Artifact | Type | Link / Path |
| :---: | :--- | :--- | :--- |
| 1 | WHOIS raw output | Text log | [`Whois Results.txt`](https://github.com/Ali-Abbas-Qazi/NETWORKWALKS-Ali-Abbas-Qazi-B083-WK2-PENTESTING-TESTING-REPORT/blob/main/PM1/Output%20.txt/Whois%20Results.txt) |
| 2 | WHOIS terminal screenshot | Screenshot | [View Asset (Image)](https://github.com/user-attachments/assets/12bfb210-1c86-4c2c-ab7d-37749bff4808) |
| 3 | WhatWeb raw output | Text log | [`Whatweb Results.txt`](https://github.com/Ali-Abbas-Qazi/NETWORKWALKS-Ali-Abbas-Qazi-B083-WK2-PENTESTING-TESTING-REPORT/blob/main/PM1/Output%20.txt/Whatweb%20Results.txt) |
| 4 | WhatWeb terminal screenshot | Screenshot | [View Asset (Image)](https://github.com/user-attachments/assets/e565cef2-4dd0-4f49-bd9c-a45dd50100bb) |
| 5 | nslookup raw output | Text log | [`nslookup Results.txt`](https://github.com/Ali-Abbas-Qazi/NETWORKWALKS-Ali-Abbas-Qazi-B083-WK2-PENTESTING-TESTING-REPORT/blob/main/PM1/Output%20.txt/nslookup%20Results.txt) |
| 6 | nslookup terminal screenshot | Screenshot | [View Asset (Image)](https://github.com/user-attachments/assets/36b6a5c2-dac9-4f28-b578-8e4dbf1641fc) |
| 7 | curl -I raw output | Text log | [`curl -I Results.txt`](https://github.com/Ali-Abbas-Qazi/NETWORKWALKS-Ali-Abbas-Qazi-B083-WK2-PENTESTING-TESTING-REPORT/blob/main/PM1/Output%20.txt/curl%20-I%20Results.txt) |
| 8 | curl -I terminal screenshot | Screenshot | [View Asset (Image)](https://github.com/user-attachments/assets/d3692563-4a58-40f0-9d23-e13efb7a3341) |
| 9 | wafw00f raw output | Text log | [`wafw00f Results.txt`](https://github.com/Ali-Abbas-Qazi/NETWORKWALKS-Ali-Abbas-Qazi-B083-WK2-PENTESTING-TESTING-REPORT/blob/main/PM1/Output%20.txt/wafw00f%20Results.txt) |
| 10 | wafw00f terminal screenshot | Screenshot | [View Asset (Image)](https://github.com/user-attachments/assets/d9e90d91-1552-4bb6-af05-59e432218569) |
| 11 | dnsrecon raw output | Text log | [`dnsrecon Results.txt`](https://github.com/Ali-Abbas-Qazi/NETWORKWALKS-Ali-Abbas-Qazi-B083-WK2-PENTESTING-TESTING-REPORT/blob/main/PM1/Output%20.txt/dnsrecon%20Results.txt) |
| 12 | dnsrecon terminal screenshot | Screenshot | [View Asset (Image)](https://github.com/user-attachments/assets/da3c7094-6c79-46a4-aa83-70cb312b878a) |

### Phase 2: Network discovery (`./PM5/`)

| # | Artifact | Type | Link / Path |
| :---: | :--- | :--- | :--- |
| 13 | Windows ipconfig terminal screenshot | Screenshot | [View Asset (Image)](https://github.com/user-attachments/assets/ade1fd75-a8a7-4f2e-ad0b-b67a69166d11) |
| 14 | IP and MAC address inventory | Text log | [`IP and MAC Address List.txt`](https://github.com/Ali-Abbas-Qazi/NETWORKWALKS-Ali-Abbas-Qazi-B083-WK2-PENTESTING-TESTING-REPORT/blob/main/PM5/IP%20and%20MAC%20Address%20List.txt) |
| 15 | Zenmap radial topology diagram | Image (PNG) | [View Asset (Image)](https://github.com/user-attachments/assets/9feebc83-4c16-4ffd-94e6-91e1e6e3f808) |
| 16 | Zenmap topology export | PDF | [`Topology.pdf`](https://github.com/Ali-Abbas-Qazi/NETWORKWALKS-Ali-Abbas-Qazi-B083-WK2-PENTESTING-TESTING-REPORT/blob/main/PM5/Topology.pdf) |
---

## Author

Ali Abbas Qazi, Security Analyst

[![LinkedIn](https://img.shields.io/badge/LinkedIn-ali--abbas--qazi-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/ali-abbas-qazi/)
[![GitHub](https://img.shields.io/badge/GitHub-Ali--Abbas--Qazi-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Ali-Abbas-Qazi)

<p align="center"><sub>This report was produced as part of a structured security assessment exercise. Findings are limited to the scope and authorization defined in section 2. © 2026 Ali Abbas Qazi.</sub></p>
