#!/usr/bin/env python3
"""
mini-nessus (intermediate)
- Runs nmap -sV to gather services
- Attempts to map service product -> CPE via NVD CPE API (keywordSearch)
- Queries NVD CVE API for CVEs matching cpeName
- Respects NVD rate limits; supports optional API key via env var NVD_API_KEY
Output: JSON report (file) + pretty terminal summary
"""
import argparse
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
import time
import json
import requests
from urllib.parse import quote_plus

# NVD endpoints (v2)
CPE_API = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Rate limiting defaults (tunable)
DELAY_WITHOUT_KEY = 6.0    # seconds between NVD requests if no API key (safe default)
DELAY_WITH_KEY = 0.6       # seconds between NVD requests if API key present

HEADERS = {}
if os.getenv("NVD_API_KEY"):
    HEADERS["apiKey"] = os.getenv("NVD_API_KEY")

def run_nmap(target, ports, xml_out, extra_args=None):
    """Run nmap -sV and write XML to xml_out"""
    args = ["nmap", "-sV", "-p", ports, "-oX", xml_out, target]
    if extra_args:
        args = args[:-2] + extra_args + args[-2:]
    print("[*] Running:", " ".join(args))
    proc = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        print("[!] Nmap returned non-zero exit: stderr:")
        print(proc.stderr)
    else:
        print("[*] Nmap finished, XML saved to", xml_out)
    return proc.returncode

def parse_nmap_xml(xml_file):
    """Return list of dicts: [{'port':int,'proto':str,'service':str,'product':str,'version':str}]"""
    tree = ET.parse(xml_file)
    root = tree.getroot()
    ns = ""  # nmap XML uses no namespace in simple cases
    results = []
    # Path: host -> ports -> port
    for host in root.findall("host"):
        for port in host.findall("./ports/port"):
            portid = int(port.get("portid", "0"))
            proto = port.get("protocol", "")
            state_el = port.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            service_el = port.find("service")
            service = service_el.get("name") if service_el is not None and "name" in service_el.attrib else ""
            product = service_el.get("product") if service_el is not None and "product" in service_el.attrib else ""
            version = service_el.get("version") if service_el is not None and "version" in service_el.attrib else ""
            results.append({
                "port": portid,
                "proto": proto,
                "service": service or "",
                "product": product or "",
                "version": version or ""
            })
    return results

def cpe_search_for_product(product_str, delay):
    """
    Query NVD CPE API using keywordSearch parameter to find candidate CPEs.
    Returns list of cpeName strings (may be empty).
    """
    if not product_str:
        return []
    # Build query param; keywordSearch is supported by the CPE API
    params = {
        "keywordSearch": product_str,
        "resultsPerPage": 10
    }
    url = CPE_API + "?keywordSearch=" + quote_plus(product_str) + "&resultsPerPage=10"
    print(f"[*] Searching CPEs for '{product_str}' ...")
    r = requests.get(url, headers=HEADERS, timeout=30)
    if r.status_code == 200:
        payload = r.json()
        cpes = []
        for item in payload.get("results", []):
            # each item may include 'cpeName' or nested objects
            # The structure can vary; look for cpeName fields
            if isinstance(item, dict):
                # look for 'cpeName' key or 'cpe23Uri' nested
                if "cpeName" in item:
                    cpes.append(item["cpeName"])
                else:
                    # fallback: check for 'cpe23Uri' inside item or its 'cpe' subfields
                    # Try multiple possibilities safely
                    if "cpe23Uri" in item:
                        cpes.append(item["cpe23Uri"])
                    else:
                        # some APIs return 'cpe' list
                        for v in item.values():
                            if isinstance(v, list):
                                for elem in v:
                                    if isinstance(elem, dict) and "cpe23Uri" in elem:
                                        cpes.append(elem["cpe23Uri"])
        time.sleep(delay)
        return cpes
    else:
        print("[!] CPE search HTTP", r.status_code, r.text[:300])
        time.sleep(delay)
        return []

def cve_query_for_cpe(cpe_name, delay, max_results=20):
    """Query CVE API with cpeName parameter. Returns list of CVE dicts."""
    url = CVE_API + "?cpeName=" + quote_plus(cpe_name) + "&resultsPerPage=" + str(max_results)
    print(f"[*] Querying CVEs for CPE: {cpe_name}")
    r = requests.get(url, headers=HEADERS, timeout=30)
    if r.status_code == 200:
        payload = r.json()
        vulns = payload.get("vulnerabilities") or payload.get("results", []) or payload.get("cveItems") or []
        # Normalize into {cveId, summary, cvss}
        out = []
        # The v2 API uses 'vulnerabilities' list with 'cve' object
        for v in vulns:
            cve = None
            if isinstance(v, dict) and "cve" in v:
                cve = v["cve"]
            elif isinstance(v, dict) and "cve" not in v and "id" in v:
                cve = v
            if not cve:
                continue
            cve_id = cve.get("id") or cve.get("CVE_data_meta", {}).get("ID")
            # summary location varies; attempt safe extraction
            desc = ""
            desc_obj = cve.get("descriptions") or cve.get("description")
            if isinstance(desc_obj, list) and desc_obj:
                desc = desc_obj[0].get("value", "")
            elif isinstance(desc_obj, dict):
                desc = desc_obj.get("value", "")
            # CVSS info (try v3)
            cvss = None
            metrics = v.get("cve", {}).get("metrics") if isinstance(v, dict) and "cve" in v else v.get("metrics")
            if metrics:
                # try cvssMetricV3
                try:
                    v3 = metrics.get("cvssMetricV3") or metrics.get("cvssMetricV31") or metrics.get("cvssV3")
                    if v3 and isinstance(v3, list) and v3:
                        cvss = v3[0].get("cvssData", {}).get("baseScore") or v3[0].get("cvssData", {})
                except Exception:
                    cvss = None
            out.append({
                "cve_id": cve_id,
                "summary": desc,
                "cvss": cvss
            })
        time.sleep(delay)
        return out
    else:
        print("[!] CVE query HTTP", r.status_code, r.text[:300])
        time.sleep(delay)
        return []

def build_report(target, nmap_services, delay):
    """For each detected service, attempt CPE -> CVE and build structure"""
    report = {
        "target": target,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "services": []
    }
    for svc in nmap_services:
        product_hint = svc.get("product") or svc.get("service") or ""
        version = svc.get("version") or ""
        search_term = (product_hint + " " + version).strip()
        if not search_term:
            search_term = svc.get("service") or ""
        cpes = cpe_search_for_product(search_term, delay)
        cve_list = []
        chosen_cpe = None
        # Query CVEs for the first sensible CPE found
        for cpe in cpes[:3]:
            chosen_cpe = cpe
            cves = cve_query_for_cpe(cpe, delay)
            if cves:
                cve_list = cves
                break
        svc_entry = {
            "port": svc["port"],
            "proto": svc["proto"],
            "service": svc["service"],
            "product": svc["product"],
            "version": svc["version"],
            "matched_cpe": chosen_cpe,
            "cves": cve_list
        }
        report["services"].append(svc_entry)
    return report

def main():
    p = argparse.ArgumentParser(description="Mini Nessus - Nmap + NVD lookup (intermediate).")
    p.add_argument("target", help="target IP or hostname")
    p.add_argument("-p", "--ports", default="1-1024", help="port range for nmap (e.g., 1-1024)")
    p.add_argument("-o", "--out", default="output/report.json", help="output JSON report file")
    p.add_argument("--xml", default="output/last_scan.xml", help="nmap XML output file")
    p.add_argument("--nmap-args", nargs="*", help="extra args to pass to nmap (e.g., -Pn)")
    p.add_argument("--no-nmap", action="store_true", help="do not run nmap; parse existing XML instead")
    p.add_argument("--max-cve", type=int, default=20, help="max CVEs to fetch per CPE")
    args = p.parse_args()

    # Ensure output dir
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(args.xml) or ".", exist_ok=True)

    # decide delay from presence of API key
    delay = DELAY_WITH_KEY if "apiKey" in HEADERS else DELAY_WITHOUT_KEY
    if not args.no_nmap:
        rc = run_nmap(args.target, args.ports, args.xml, extra_args=args.nmap_args)
        if rc != 0:
            print("[!] Nmap may have failed, but will try to parse XML if present.")

    services = parse_nmap_xml(args.xml)
    if not services:
        print("[*] No open services found in Nmap output (or XML parse failed).")
    else:
        print(f"[*] Found {len(services)} open services. Querying NVD (delay {delay}s between requests)...")
        report = build_report(args.target, services, delay)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print("[*] Report saved to", args.out)
        # Print a short summary
        for s in report["services"]:
            print(f" - {s['port']}/{s['proto']} {s['service']} {s['product']} {s['version']}")
            if s["cves"]:
                print(f"    -> CVEs: {len(s['cves'])} (example: {s['cves'][0]['cve_id']})")

if __name__ == "__main__":
    main()
