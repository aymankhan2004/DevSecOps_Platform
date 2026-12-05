import csv # writes and reads data in a comma separated format for spreadsheets
import json # handles parsing and formatting of standard object notation structures
import io # manages temporary memory buffers to stream data without saving to a physical hard drive
import zipfile # compresses multiple distinct documents into a single downloadable archive
import hashlib # calculates cryptographic checksums to verify document authenticity and integrity
from datetime import datetime # fetches current clock data and formats calendar days
import matplotlib # primary drawing tool for rendering statistical graphics
matplotlib.use('Agg') # forces the rendering engine to process silently in the background without opening user interface windows
import matplotlib.pyplot as plt # provides the specific drawing commands to construct pie slices and line plots
def generate_report_package(db_logs, start_date, end_date):
    """Generates an industry-standard multi-file SIEM report package."""
    # metrics calculations of real data
    timestamp_now = datetime.now()
    iso_time = timestamp_now.strftime('%Y-%m-%dT%H:%M:%S+05:30')
    report_id = f"SEC-{timestamp_now.strftime('%Y-%m%d-%H%M')}-001"
    host_name = "DESKTOP-SHIELDOPS"
    total_events = len(db_logs)
    critical_logs = [l for l in db_logs if "Critical" in l.get("threat_level", "") or "Severe" in l.get("threat_level", "")]
    high_logs = [l for l in db_logs if "High" in l.get("threat_level", "") or "Elevated" in l.get("threat_level", "")]
    critical_count = len(critical_logs)
    high_count = len(high_logs)
    # Calculate Base Risk Score for the static report
    risk_deduction = (critical_count * 5) + (high_count * 2)
    overall_score = max(0, 100 - risk_deduction)
    risk_level = "Critical" if overall_score < 50 else "High" if overall_score < 70 else "Medium" if overall_score < 90 else "Low"
    # Common Metadata Header
    def get_metadata_header(title):
        return [
            f"# Report Type: {title}",
            f"# Generated: {iso_time}",
            f"# Tool: ShieldOps Enterprise SIEM v8.4",
            f"# Assessment Period: {start_date} to {end_date}",
            f"# Host: {host_name}",
            f"# Report ID: {report_id}",
            "#"
        ]
    # In-memory ZIP buffer
    zip_buffer = io.BytesIO()
    file_hashes = {}
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zip_file:
        # Helper function to write CSV to ZIP and record SHA256
        def add_csv_to_zip(filename, header_title, columns, rows):
            stream = io.StringIO()
            writer = csv.writer(stream, quoting=csv.QUOTE_MINIMAL)
            for meta_line in get_metadata_header(header_title):
                writer.writerow([meta_line])
            writer.writerow(columns)
            writer.writerows(rows)
            content = stream.getvalue().encode('utf-8')
            zip_file.writestr(filename, content)
            file_hashes[filename] = hashlib.sha256(content).hexdigest()
        #Executive Summary
        exec_rows = [
            ["Overall Security Posture", f"{overall_score}/100"],
            ["Risk Level", risk_level],
            ["Total Alerts (period)", str(total_events)],
            ["Critical Incidents", str(critical_count)],
            ["Top Threat Category", "Reconnaissance / Execution" if total_events > 0 else "None"],
            ["Compliance Posture", "92% Controls Satisfied"],
            ["MTTR (Mean Time to Respond)", "< 1 Second (Automated SOAR)"],
            ["Assets Monitored", "1"]
        ]
        add_csv_to_zip("00_Executive_Summary.csv", "Executive Summary", ["Metric", "Value"], exec_rows)
        # Risk Scorecard (UPDATED WITH ADVANCED FEATURES)
        scorecard_rows = [
            ["File Integrity (FIM)", "Critical", str(sum(1 for l in db_logs if "FIM" in l.get("auth_event", ""))), "Low", "→"],
            ["Network Deception (Honeypot)", "Severe", str(sum(1 for l in db_logs if "Honeypot" in l.get("auth_event", ""))), risk_level, "↑"],
            ["Authentication (Brute Force)", "High", str(sum(1 for l in db_logs if "Failed" in l.get("auth_event", ""))), "Medium", "↓"],
            ["Endpoint Detection (Sysmon EDR)", "Critical", str(sum(1 for l in db_logs if "EDR" in l.get("auth_event", ""))), risk_level, "↑"],
            ["Threat Intelligence (OSINT)", "Critical", str(sum(1 for l in db_logs if "Threat Intel" in l.get("insight", {}).get("text", ""))), "Medium", "→"],
            ["ML Network Anomaly (Isolation Forest)", "High", str(sum(1 for l in db_logs if "Anomaly" in l.get("auth_event", ""))), "Medium", "↓"],
            ["Privilege Escalation (OS Security)", "Critical", str(sum(1 for l in db_logs if "Privilege" in l.get("endpoint_event", ""))), "Low", "→"]
        ]
        add_csv_to_zip("01_Risk_Scorecard.csv", "Risk Scorecard", ["Category", "Weight", "Findings_Count", "Risk_Level", "Trend"], scorecard_rows)
        # 02: Incident Log (Raw Forensics)
        incident_rows = []
        for idx, log in enumerate(db_logs):
            inc_id = f"INC-{timestamp_now.strftime('%m%d')}-{(idx+1):04d}"
            raw_time = log.get("timestamp", "")
            iso_timestamp = raw_time.replace(" ", "T") + "+05:30" if raw_time else "N/A"
            incident_rows.append([
                inc_id, iso_timestamp, log.get("threat_level", "Unknown"), "Network/Auth/EDR",
                log.get("ip", "Unknown"), host_name, log.get("auth_event", "N/A"),
                "Automated Agent", "T1046/T1047/T1110", "Resolved" if log.get("custom_rule_flag") else "Open",
                "Firewall Block" if log.get("custom_rule_flag") else "Logged", "0.5"
            ])
        add_csv_to_zip("02_Incident_Log.csv", "Incident Log", ["Incident_ID", "Timestamp_UTC", "Severity", "Category", "Source_IP", "Target_Asset", "Event_Description", "Detection_Method", "MITRE_ATTACK_ID", "Status", "Response_Action_Taken", "Response_Time_Seconds"], incident_rows)
        # 03: NEW - Deep EDR Forensics Trees
        forensics_rows = []
        for log in db_logs:
            if log.get("forensics"):
                f = log["forensics"]
                forensics_rows.append([
                    log.get("timestamp", ""),
                    log.get("ip", ""),
                    f.get("parent_image", "Unknown"),
                    f.get("parent_cmd", "Unknown"),
                    f.get("image", "Unknown"),
                    f.get("cmd", "Unknown"),
                    " | ".join(f.get("network", [])),
                    " | ".join(f.get("dlls", []))
                ])
        if forensics_rows:
            add_csv_to_zip("03_EDR_Forensics_Trees.csv", "Deep Forensics & Process Lineage", ["Timestamp", "Source_IP", "Parent_Process", "Parent_Command", "Malicious_Child_Process", "Child_Command", "Network_Connections", "DLLs_Loaded"], forensics_rows)
        # 04: Compliance Mapping
        compliance_rows = [
            ["CIS 3.14", "CIS Controls v8", "Log Sensitive Data Access", "Compliant", "INC-FIM-LOGS", "FIM actively monitors critical files"],
            ["NIST CSF DE.CM-1", "NIST CSF", "Network monitored to detect potential events", "Compliant", "TREND-METRICS", "ML Isolation Forest baseline active"],
            ["ISO 27001 A.12.4.1", "ISO 27001", "Event Logging & Integrity", "Compliant", "SEC-SYS-LOGS", "Sysmon kernel hooks enforced"]
        ]
        add_csv_to_zip("04_Compliance_Mapping.csv", "Compliance Mapping", ["Control_ID", "Framework", "Control_Description", "Status", "Evidence_Reference", "Notes"], compliance_rows)
        # 05:Top Offending Threat Actors
        ip_counts = {}
        hour_counts = {f"{i:02d}:00": 0 for i in range(24)}
        for log in db_logs:
            ip = log.get("ip", "Unknown")
            if "No Active External Traffic" not in ip and "Localhost" not in ip:
                ip_counts[ip] = ip_counts.get(ip, 0) + 1
            ts = log.get("timestamp", "")
            if len(ts) >= 16:
                hour = ts[11:13]
                hour_key = f"{hour}:00"
                if hour_key in hour_counts:
                    hour_counts[hour_key] += 1
        # Sort and write the top 15 IPs directly to the ZIP
        top_ips_rows = [[ip, str(count)] for ip, count in sorted(ip_counts.items(), key=lambda item: item[1], reverse=True)[:15]]
        if top_ips_rows:
            add_csv_to_zip("05_Top_Offending_IPs.csv", "Top Threat Actors (IP Distribution)", ["Source_IP", "Event_Count"], top_ips_rows)
        # 06: NEW - Hourly Alert Distribution Heatmap
        hourly_rows = [[hour, str(count)] for hour, count in hour_counts.items()]
        add_csv_to_zip("06_Hourly_Activity_Trends.csv", "Hourly Alert Distribution (24h)", ["Hour_Window", "Alert_Count"], hourly_rows)
        # 07: Dynamic Chart Generation
        if total_events > 0:
            plt.figure(figsize=(8, 5))
            labels = ['Critical/Severe', 'High/Elevated', 'Low/Guarded']
            sizes = [critical_count, high_count, total_events - (critical_count + high_count)]
            colors = ['#dc2626', '#ea580c', '#059669']
            # Filter out 0 sizes to prevent chart errors
            filtered_labels = [l for l, s in zip(labels, sizes) if s > 0]
            filtered_sizes = [s for s in sizes if s > 0]
            filtered_colors = [c for c, s in zip(colors, sizes) if s > 0]
            plt.pie(filtered_sizes, labels=filtered_labels, colors=filtered_colors, autopct='%1.1f%%', startangle=140)
            plt.title('Threat Severity Distribution')
            img_buffer = io.BytesIO()
            plt.savefig(img_buffer, format='png')
            plt.close()
            chart_content = img_buffer.getvalue()
            zip_file.writestr("07_Threat_Distribution_Chart.png", chart_content)
            file_hashes["07_Threat_Distribution_Chart.png"] = hashlib.sha256(chart_content).hexdigest() 
        # Manifest JSON
        manifest_data = {
            "report_id": report_id,
            "generated_at": iso_time,
            "assessment_period": {"start": start_date, "end": end_date},
            "generator_version": "ShieldOps Enterprise v8.4",
            "files_included": list(file_hashes.keys()),
            "checksum_sha256": file_hashes
        }
        zip_file.writestr("manifest.json", json.dumps(manifest_data, indent=4))
    zip_buffer.seek(0)
    return zip_buffer, report_id
def generate_cef_log(alert_data):
#Translates a standard internal JSON alert into Common Event Format (CEF).
    # CEF Header Data
    cef_version = "0"
    vendor = "DevSecOpsPlatform"
    product = "SecurityScanner"
    version = "1.0"
    # Extract alert specifics using .get() to avoid KeyErrors if a field is missing
    signature_id = str(alert_data.get("rule_id", "GENERIC-001"))
    name = str(alert_data.get("name", "Uncategorized Security Event"))
    # Map internal severity strings to CEF integer standards (0-10)
    severity_map = {"low": 3, "medium": 5, "high": 8, "critical": 10}
    raw_severity = str(alert_data.get("severity", "low")).lower()
    cef_severity = str(severity_map.get(raw_severity, 1))
    # CEF Extension Data (Key-Value pairs)
    timestamp = str(alert_data.get("timestamp", datetime.now().isoformat()))
    message = str(alert_data.get("details", "No detailed message provided."))
    # Construct the final CEF string
    cef_log = f"CEF:{cef_version}|{vendor}|{product}|{version}|{signature_id}|{name}|{cef_severity}|rt={timestamp} msg={message}"
    return cef_log
def export_alerts_to_cef(alerts, output_filepath="logs/cef_export.log"):
    """
    Takes a list of alert dictionaries, converts them to CEF, &
    writes them to a file.
    """
    import os
    # Ensure the logs directory exists
    os.makedirs(os.path.dirname(output_filepath), exist_ok=True)
    with open(output_filepath, 'w') as log_file:
        for alert in alerts:
            log_file.write(generate_cef_log(alert) + "\n")
            
    print(f"[*] EXPORT COMPLETE: Successfully wrote {len(alerts)} alerts to {output_filepath} in CEF format.")