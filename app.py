import streamlit as st
import pandas as pd
import os
import cv2
import config
import base64
import re
import json
import shutil
from core.face_rec import verify_admin_face_2fa, capture_admin_dataset, check_live_face
from core.utils import get_network_details, take_desktop_screenshot
from core.monitor import initialize_fim_baseline, SIEMHandler, Observer
from datetime import datetime

# ==========================================
# FORENSIC UTILITIES INTEGRATION
# ==========================================
EVIDENCE_DIR = "evidence"
if not os.path.exists(EVIDENCE_DIR):
    os.makedirs(EVIDENCE_DIR)

def capture_unauthorized_person():
    """Webcam se us bande ki photo leta hai jisne system par unauthorized activity ki."""
    cap = cv2.VideoCapture(0)
    if not cap.isOpened():
        return None
        
    for _ in range(5):
        ret, frame = cap.read()
        
    ret, frame = cap.read()
    if ret:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        img_filename = f"intruder_{timestamp}.jpg"
        img_path = os.path.join(EVIDENCE_DIR, img_filename)
        cv2.imwrite(img_path, frame)
        cap.release()
        return img_path  
        
    cap.release()
    return None

def get_file_diff_evidence(file_name):
    """File integrity target ke badle hue text ka snapshot snippet nikalta hai."""
    try:
        file_path = os.path.join(config.MONITORED_DIR, file_name)
        if not os.path.exists(file_path):
            return "File Integrity Warning: Target file was completely deleted from ecosystem node."
            
        with open(file_path, 'r', errors='ignore') as f:
            lines = f.readlines()
            
        if lines:
            last_lines = "".join(lines[-3:])
            return f"--- Modified Content Snippet ---\n{last_lines}\n---------------------------------"
        return "System Warning: File contents empty or metadata attributes modified."
    except Exception as e:
        return f"Forensic Read Failure: {str(e)}"

# ==========================================
# DYNAMIC COMPLIANCE PDF REPORT GENERATOR
# ==========================================
def generate_html_pdf_report(df_alerts):
    """Generates an executive HTML layout report embedded with base64 graphics for high-fidelity PDF output."""
    html_content = f"""
    <html>
    <head>
        <style>
            body {{ font-family: 'Segoe UI', Arial, sans-serif; background-color: #ffffff; color: #333333; padding: 25px; }}
            .header {{ text-align: center; border-bottom: 3px solid #1e3a8a; padding-bottom: 15px; margin-bottom: 20px; }}
            .title {{ color: #1e3a8a; font-size: 24px; font-weight: bold; }}
            .meta {{ font-size: 12px; color: #666666; margin-top: 5px; }}
            .card {{ border: 1px solid #cbd5e1; border-radius: 6px; padding: 15px; margin-top: 15px; background-color: #f8fafc; }}
            .critical {{ border-left: 5px solid #dc2626; }}
            .warning {{ border-left: 5px solid #d97706; }}
            table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
            td {{ padding: 6px; font-size: 13px; vertical-align: top; }}
            .lbl {{ font-weight: bold; color: #475569; width: 25%; }}
            .hash {{ font-family: 'Courier New', monospace; background-color: #e2e8f0; padding: 2px 5px; font-size: 11px; word-break: break-all; }}
            .box {{ background-color: #1e293b; color: #38bdf8; font-family: 'Courier New', monospace; padding: 10px; border-radius: 4px; font-size: 11px; white-space: pre-wrap; }}
            .screenshot-img {{ max-width: 300px; margin-top: 8px; border: 1px solid #cbd5e1; border-radius: 4px; }}
        </style>
    </head>
    <body>
        <div class="header">
            <div class="title">PHRONSIS FORENSIC SIEM AUDIT REPORT</div>
            <div class="meta">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
        </div>
    """
    
    for idx, row in df_alerts.iterrows():
        is_fail = "Login Failure" in str(row.get('alert_type', ''))
        cls = "critical" if is_fail else "warning"
        
        orig_hash = row.get('orig_hash')
        if pd.isna(orig_hash) or str(orig_hash).lower() == 'nan' or orig_hash == 'N/A':
            orig_hash = "SECURE REFERENCE FILE BASELINE GENERATED AT ENROLLMENT"
            
        curr_hash = str(row.get('hash', 'N/A'))
        
        html_content += f"""
        <div class="card {cls}">
            <h4 style="margin: 0; color: #0f172a;">Incident #{idx + 1}: {row.get('alert_type', 'N/A')}</h4>
            <table>
                <tr><td class="lbl">Timestamp</td><td>{row.get('timestamp', 'N/A')}</td></tr>
                <tr><td class="lbl">Target Asset</td><td>{row.get('target', 'N/A')}</td></tr>
                <tr><td class="lbl">Host IP / MAC</td><td>{row.get('ip', 'N/A')} / {row.get('mac', 'N/A')}</td></tr>
        """
        
        if is_fail:
            img_path = row.get('screenshot')
            if img_path and os.path.exists(img_path):
                try:
                    with open(img_path, "rb") as f:
                        b64_img = base64.b64encode(f.read()).decode()
                    html_content += f"""<tr><td class="lbl">Intruder Capture</td><td><img class="screenshot-img" src="data:image/jpeg;base64,{b64_img}"/></td></tr>"""
                except Exception:
                    html_content += "<tr><td class='lbl'>Intruder Capture</td><td>Evidence file unreadable.</td></tr>"
        else:
            html_content += f"""
                <tr><td class="lbl">Original Baseline Hash</td><td><span class="hash">{orig_hash}</span></td></tr>
                <tr><td class="lbl">Current Mutated Hash</td><td><span class="hash">{curr_hash}</span></td></tr>
            """
            diff = get_file_diff_evidence(row.get('target', ''))
            html_content += f"""<tr><td class="lbl">Payload Evidence</td><td><div class="box">{diff}</div></td></tr>"""
            
            img_path = row.get('screenshot')
            if img_path and os.path.exists(img_path):
                try:
                    with open(img_path, "rb") as f:
                        b64_img = base64.b64encode(f.read()).decode()
                    html_content += f"""<tr><td class="lbl">Culprit Snapshot (File Modifier)</td><td><img class="screenshot-img" src="data:image/jpeg;base64,{b64_img}"/></td></tr>"""
                except Exception:
                    pass
            
        html_content += "</table></div>"
        
    html_content += "</body></html>"
    return html_content

def render_threat_logs(df_alerts):
    """Common function to render threat alerts neatly for both Admin and Client."""
    st.subheader("Real-Time Threat Detection Log Feeds")
    
    html_data = generate_html_pdf_report(df_alerts)
    b64_html = base64.b64encode(html_data.encode()).decode()
    pdf_href = f"""
        <a href="data:text/html;base64,{b64_html}" download="Phronsis_SIEM_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html" style="text-decoration:none;">
            <button style="background-color: #0284c7; color: white; border: none; border-radius: 4px; padding: 8px 16px; font-weight: bold; cursor: pointer;">
                Download & Print Official PDF Report
            </button>
        </a>
    """
    st.markdown(pdf_href, unsafe_allow_html=True)
    st.write("")
    
    for index, row in df_alerts.iterrows():
        orig_hash_val = row.get('orig_hash')
        if pd.isna(orig_hash_val) or str(orig_hash_val).lower() == 'nan' or orig_hash_val == 'N/A':
            display_orig = "SECURE REFERENCE FILE BASELINE GENERATED AT ENROLLMENT"
        else:
            display_orig = str(orig_hash_val)
            
        with st.expander(f" {row['alert_type']} | Timestamp: {row['timestamp']} | Target: {row['target']}"):
            st.write(f"**Origin Network Parameters Node IP:** {row['ip']}")
            st.write(f"**Origin Hardware Node MAC:** {row['mac']}")
            
            if "Login Failure" in row['alert_type']:
                st.write(f"**Cryptographic Verification Node SHA-256 Hash:** `N/A (Authentication Layer Breach)`")
                if row['screenshot'] and os.path.exists(row['screenshot']):
                    st.image(row['screenshot'], caption="Biometric Breach Profile: Active Webcam Capture of Actor Node.", width=400)
            else:
                st.write(f"**Original Baseline Reference Hash:** `{display_orig}`")
                st.write(f"**Current Mutated Runtime Hash:** `{row['hash']}`")
                
                diff_data = get_file_diff_evidence(row['target'])
                st.markdown("**Forensic Volatile Payload Ingestion Evidence:**")
                st.code(diff_data, language="text")
                
                if row.get('screenshot') and os.path.exists(row['screenshot']):
                    st.image(row['screenshot'], caption="Forensic Profile: Webcam Capture during File Integrity Violation.", width=400)

# ==========================================
# STREAMLIT CONFIG & INITIALIZATION ENGINE
# ==========================================
st.set_page_config(page_title="Phronsis AI-SIEM Engine", layout="wide")

# JS injection to sync LocalStorage state back into URL query parameters upon reloading
js_bridge = """
<script>
    const auth = localStorage.getItem("phronsis_auth");
    const role = localStorage.getItem("phronsis_role");
    const client_user = localStorage.getItem("phronsis_client_user");
    const active_tab = localStorage.getItem("phronsis_active_tab");
    
    const urlParams = new URLSearchParams(window.location.search);
    let updated = false;
    
    if (auth === "true" && urlParams.get("authenticated") !== "true") {
        urlParams.set("authenticated", "true");
        urlParams.set("stored_role", role);
        if (client_user) urlParams.set("stored_client", client_user);
        if (active_tab) urlParams.set("stored_tab", active_tab);
        updated = true;
    }
    if (updated) {
        window.location.search = urlParams.toString();
    }
</script>
"""
st.markdown(js_bridge, unsafe_allow_html=True)

# Parse query metrics hydrated from the client-side storage execution
query_params = st.query_params

if query_params.get("authenticated") == "true":
    st.session_state.authenticated = True
    st.session_state.user_role = query_params.get("stored_role")
    if query_params.get("stored_client"):
        st.session_state.client_username = query_params.get("stored_client")
    if "active_tab" not in st.session_state and query_params.get("stored_tab"):
        st.session_state.active_tab = query_params.get("stored_tab")

# Fallback definitions if session state is entirely void
if 'authenticated' not in st.session_state:
    st.session_state.authenticated = False
    st.session_state.user_role = None

if 'fim_initialized' not in st.session_state:
    initialize_fim_baseline()
    st.session_state.observer = Observer()
    st.session_state.observer.schedule(SIEMHandler(), path=config.MONITORED_DIR, recursive=True)
    st.session_state.observer.start()
    st.session_state.fim_initialized = True

is_admin_route = query_params.get("role") == "admin"

# Helper functions to push internal session updates out into HTML5 storage layout structures
def write_storage_tokens(role, client_user="", tab=""):
    st.markdown(f"""
    <script>
        localStorage.setItem("phronsis_auth", "true");
        localStorage.setItem("phronsis_role", "{role}");
        localStorage.setItem("phronsis_client_user", "{client_user}");
        localStorage.setItem("phronsis_active_tab", "{tab}");
    </script>
    """, unsafe_allow_html=True)

def purge_storage_tokens():
    st.markdown("""
    <script>
        localStorage.removeItem("phronsis_auth");
        localStorage.removeItem("phronsis_role");
        localStorage.removeItem("phronsis_client_user");
        localStorage.removeItem("phronsis_active_tab");
    </script>
    """, unsafe_allow_html=True)

def set_storage_tab(tab_name):
    st.markdown(f"""
    <script>
        localStorage.setItem("phronsis_active_tab", "{tab_name}");
    </script>
    """, unsafe_allow_html=True)


# ROUTING VIEW PANELS (LOGIN STATE)
if not st.session_state.authenticated:
    if is_admin_route:
        if os.path.exists("logo.png"):
            log_col, title_col = st.columns([1, 5])
            with log_col:
                st.image("logo.png", width=110)
            with title_col:
                st.markdown("<h1 style='margin-top: 15px;'>Phronsis Admin Terminal Registeration</h1>", unsafe_allow_html=True)
        else:
            st.title("Phronsis Unified Admin Terminal Node")
            
        admin_registered = config.is_admin_registered()
        
        if not admin_registered:
            st.warning("No Admin Account Registered. Please establish credentials and facial mapping.")
            st.subheader("Admin Account Initial Registration")
            
            new_admin_user = st.text_input("Admin Username", key="reg_user")
            new_admin_pass = st.text_input("Admin Password", type="password", key="reg_pass")
            
            if st.button("Register Admin Face Dataset (100 Samples)"):
                if not new_admin_user or not new_admin_pass:
                    st.error("Username and Password cannot be empty.")
                elif len(new_admin_pass) < 8:
                    st.error("Weak Password: Password must be at least 8 characters long.")
                elif not re.search(r"[!@#$%^&*(),.?\":{}|<>_]", new_admin_pass):
                    st.error("Weak Password: Password must include at least one special character (e.g., @, #, $, %, etc.).")
                else:
                    with st.spinner("Opening camera... Capture sequence starting."):
                        success = capture_admin_dataset()
                        if success:
                            creds = {"username": new_admin_user, "password": new_admin_pass}
                            with open(config.CREDENTIALS_FILE, 'w') as f:
                                json.dump(creds, f)
                            st.success("Admin Profile & Face Dataset saved successfully across 100 angles! Rerunning...")
                            st.rerun()
                        else:
                            st.error("Registration terminated prematurely. Face mapping dataset not saved.")
        else:
            st.subheader("Admin Multi-Factor Verification")
            username = st.text_input("Username", key="admin_user")
            password = st.text_input("Password", type="password", key="admin_pass")
            
            if st.button("Authenticate Server Portal"):
                saved_creds = config.load_admin_credentials()
                if saved_creds and username == saved_creds["username"] and password == saved_creds["password"]:
                    st.info("Performing live facial mapping analysis...")
                    if verify_admin_face_2fa():
                        st.session_state.authenticated = True
                        st.session_state.user_role = "admin"
                        write_storage_tokens("admin", tab="SIEM Monitoring Control Panel")
                        st.query_params.update({"authenticated": "true", "stored_role": "admin", "stored_tab": "SIEM Monitoring Control Panel"})
                        st.rerun()
                    else:
                        intruder_img_path = capture_unauthorized_person()
                        ip, mac = get_network_details()
                        
                        fail_node = {
                            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "alert_type": "Critical: Unauthorized Login Failure",
                            "target": "Admin Control Console",
                            "hash": "N/A",
                            "orig_hash": "N/A",
                            "ip": ip,
                            "mac": mac,
                            "screenshot": intruder_img_path
                        }
                        config.alerts_db.insert(0, fail_node)
                        st.error("2FA Biometric Face matching failed. Incident logged to security logs.")
                        
                        if intruder_img_path and os.path.exists(intruder_img_path):
                            st.image(intruder_img_path, caption="Captured Intruder Face Evidence", width=450)
                else:
                    st.error("Invalid textual authorization token parameters.")
    else:
        if os.path.exists("logo.png"):
            log_col, title_col = st.columns([1, 5])
            with log_col:
                st.image("logo.png", width=110)
            with title_col:
                st.markdown("<h1 style='margin-top: 15px;'>Phronsis Third-Party Tenant Remote Portal</h1>", unsafe_allow_html=True)
        else:
            st.title("Phronsis Third-Party Tenant Remote Portal")
            
        st.subheader("Secure Client Space Identity Verification")
        tp_user = st.text_input("Client Username", key="tp_user")
        tp_pass = st.text_input("Client Password", type="password", key="tp_pass")
        
        if st.button("Client Handshake Login"):
            if tp_user in config.registered_clients and config.registered_clients[tp_user]['password'] == tp_pass:
                st.session_state.authenticated = True
                st.session_state.user_role = "client"
                st.session_state.client_username = tp_user
                write_storage_tokens("client", client_user=tp_user, tab="Threat Logs Feed")
                st.query_params.update({"authenticated": "true", "stored_role": "client", "stored_client": tp_user})
                st.rerun()
            else:
                st.error("Invalid client lease configuration credentials provided.")

else:
    st.sidebar.title("Phronsis SIEM")
    
    if os.path.exists("logo.png"):
        st.sidebar.image("logo.png", use_column_width=True)
        st.sidebar.markdown("<br>", unsafe_allow_html=True)
        
    st.sidebar.write(f"Active Identity Profile: **{st.session_state.user_role.upper()}**")
    
    if st.sidebar.button("Terminated Session (Logout)"):
        st.session_state.authenticated = False
        st.session_state.user_role = None
        purge_storage_tokens()
        st.query_params.clear()
        st.rerun()

    # ADMIN VIEWS
    if st.session_state.user_role == "admin":
        admin_tabs = ["SIEM Monitoring Control Panel", "Third-Party Registration", "Delete Account"]
        
        default_idx = 0
        hydrated_tab = query_params.get("stored_tab")
        if hydrated_tab in admin_tabs:
            default_idx = admin_tabs.index(hydrated_tab)
            
        page = st.sidebar.radio("Navigate Control Modules", admin_tabs, index=default_idx)
        
        if query_params.get("stored_tab") != page:
            set_storage_tab(page)
            st.query_params.update({"authenticated": "true", "stored_role": "admin", "stored_tab": page})
        
        if page == "SIEM Monitoring Control Panel":
            st.title("Phronsis Enterprise Security Monitoring Engine")
            st.markdown("---")
            
            col1, col2, col3 = st.columns(3)
            col1.metric("Total Operational Indicators", len(config.alerts_db))
            col2.metric("Target Scope Monitored Path", f".../{os.path.basename(config.MONITORED_DIR)}")
            
            live_status = "UNSECURED (Admin Absent)"
            if check_live_face():
                live_status = "SECURED (Admin Active)"
            col3.metric("Live System State Status", live_status)
            
            if len(config.alerts_db) > 0:
                df_alerts = pd.DataFrame(config.alerts_db)
                st.subheader("Security Event Activity Vector Graph")
                type_counts = df_alerts['alert_type'].value_counts()
                st.bar_chart(type_counts)
                
                render_threat_logs(df_alerts)
            else:
                st.info("System operational integrity baseline intact. No threat indicators generated yet.")
                
        elif page == "Third-Party Registration":
            st.title("Register Remote System Node Tenant leases")
            st.markdown("---")
            
            with st.form("Client Registration Form"):
                new_user = st.text_input("Assign Remote Portal Lease Username")
                new_pass = st.text_input("Assign Remote Portal Lease Password", type="password")
                target_ip = st.text_input("Authorized Bind Node Network IP Address")
                target_mac = st.text_input("Authorized Bind Node Hardware MAC Address")
                
                submit = st.form_submit_button("Provision Tenant Account Lease Structure")
                if submit:
                    if new_user and new_pass and target_ip and target_mac:
                        config.registered_clients[new_user] = {
                            "password": new_pass,
                            "ip": target_ip,
                            "mac": target_mac
                        }
                        st.success(f"Tenant Node '{new_user}' pipeline operational lease generated cleanly!")
                    else:
                        st.error("All structural payload variables are mandatory for endpoint registrations.")
                        
            if config.registered_clients:
                st.subheader("Registered Active Remote Operational Systems Nodes")
                st.json(config.registered_clients)

        elif page == "Delete Account":
            st.title("Danger Zone: Dissolve Admin Authority Node")
            st.markdown("---")
            st.error("Deleting this account will permanently clean Data.")
            
            del_user = st.text_input("Enter Active Admin Username to Confirm", key="del_u")
            del_pass = st.text_input("Enter Active Admin Password to Confirm", type="password", key="del_p")
            
            if st.button("Permanently Delete Admin Account"):
                saved_creds = config.load_admin_credentials()
                if saved_creds and del_user == saved_creds["username"] and del_pass == saved_creds["password"]:
                    if os.path.exists(config.CREDENTIALS_FILE):
                        os.remove(config.CREDENTIALS_FILE)
                    
                    if os.path.exists(config.DATASET_DIR):
                        shutil.rmtree(config.DATASET_DIR)
                        os.makedirs(config.DATASET_DIR, exist_ok=True)
                        
                    st.success("Admin Account Delete successfully! System resetting to raw state...")
                    
                    st.session_state.authenticated = False
                    st.session_state.user_role = None
                    purge_storage_tokens()
                    st.query_params.clear()
                    st.rerun()
                else:
                    st.error("Authentication check failed. Invalid username or password input parameters.")

    # THIRD PARTY/CLIENT VIEW WITH ALERTS FEED
    elif st.session_state.user_role == "client":
        st.title(f"Remote Managed Workspace Node Profile: {st.session_state.client_username}")
        st.success("Authentication validated cleanly. System reporting in baseline production loop state.")
        st.info("Continuous security validation telemetry processing directly to the Admin Hub infrastructure Node.")
        st.markdown("---")
        
        if len(config.alerts_db) > 0:
            df_alerts = pd.DataFrame(config.alerts_db)
            render_threat_logs(df_alerts)
        else:
            st.info("No system file anomalies or registration alerts recorded on your tenant stream.")