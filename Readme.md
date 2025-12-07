# 🔍 Mini Nessus – Python Vulnerability Scanner (Intermediate Version)

A lightweight vulnerability scanner inspired by Nessus.  
This tool automates:

- `nmap -sV` service discovery  
- Parsing open ports + product/version info  
- Mapping services → CPEs using the **NVD CPE API**  
- Fetching vulnerabilities (CVEs) using the **NVD CVE API**  
- Producing a clear JSON vulnerability report  

This is an **intermediate-level cybersecurity project**, ideal for CEH learners and anyone building a security GitHub portfolio.

---

## 🚀 Features

### ✔ Automated Service Detection
Uses:
```bash
nmap -sV
