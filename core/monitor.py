import os
import hashlib
import time
from datetime import datetime
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import config
from core.face_rec import check_live_face
from core.utils import get_network_details, take_desktop_screenshot

FILE_HASHES = {}

def calculate_sha256(filepath):
    """Calculates the SHA-256 hash of a file."""
    hasher = hashlib.sha256()
    try:
        with open(filepath, 'rb') as f:
            buf = f.read()
            hasher.update(buf)
        return hasher.hexdigest()
    except Exception:
        return None

def initialize_fim_baseline():
    """Scans the monitored directory to record the original file hashes."""
    global FILE_HASHES
    FILE_HASHES.clear()
    for root, _, files in os.walk(config.MONITORED_DIR):
        for file in files:
            path = os.path.join(root, file)
            f_hash = calculate_sha256(path)
            if f_hash:
                FILE_HASHES[path] = f_hash

class SIEMHandler(FileSystemEventHandler):
    """Handles integrity modification triggers and malicious ingestion scanning."""
    
    def on_modified(self, event):
        if event.is_directory:
            return
            
        filepath = event.src_path
        current_hash = calculate_sha256(filepath)
        old_hash = FILE_HASHES.get(filepath)
        
        is_malicious = any(x in os.path.basename(filepath).lower() for x in ['.exe', '.bat', '.sh', 'malware', 'virus'])
        
        if is_malicious:
            self.trigger_alert("Malicious File Detected", filepath, current_hash or "N/A", bypass_checks=False)
            return

        if old_hash and current_hash != old_hash:
            # Update baseline dynamic memory
            FILE_HASHES[filepath] = current_hash
            
            admin_present = check_live_face()
            if not admin_present:
                self.trigger_alert("Unauthorized File Modification (FIM Mismatch)", filepath, current_hash)
                
    def on_created(self, event):
        if event.is_directory:
            return
        filepath = event.src_path
        current_hash = calculate_sha256(filepath)
        FILE_HASHES[filepath] = current_hash
        
        is_malicious = any(x in os.path.basename(filepath).lower() for x in ['.exe', '.bat', '.sh', 'malware', 'virus'])
        if is_malicious:
            self.trigger_alert("Malicious Ingestion Event Triggered", filepath, current_hash, bypass_checks=False)

    def trigger_alert(self, title, filepath, current_hash, bypass_checks=True):
        ip, mac = get_network_details()
        ss_path = take_desktop_screenshot(title.replace(" ", "_"))
        
        alert_node = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "alert_type": title,
            "target": os.path.basename(filepath),
            "hash": current_hash,
            "ip": ip,
            "mac": mac,
            "screenshot": ss_path
        }
        config.alerts_db.insert(0, alert_node)