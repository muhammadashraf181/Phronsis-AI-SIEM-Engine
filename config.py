import os
import json

# Paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_DIR = os.path.join(BASE_DIR, "dataset")
ALERTS_DIR = os.path.join(BASE_DIR, "captured_alerts")
MONITORED_DIR = os.path.join(BASE_DIR, "monitored_directory")
CREDENTIALS_FILE = os.path.join(BASE_DIR, "admin_credentials.json")

# Ensure directories exist
for folder in [DATASET_DIR, ALERTS_DIR, MONITORED_DIR]:
    os.makedirs(folder, exist_ok=True)

# Helper function to check if Admin is registered
def is_admin_registered():
    """Checks if the admin credentials file exists and has data, and face dataset exists."""
    if not os.path.exists(CREDENTIALS_FILE):
        return False
    try:
        with open(CREDENTIALS_FILE, 'r') as f:
            data = json.load(f)
            if not data.get("username") or not data.get("password"):
                return False
    except Exception:
        return False
        
    # Also check if dataset folder contains images
    if os.path.exists(DATASET_DIR):
        images = [f for f in os.listdir(DATASET_DIR) if f.endswith('.jpg')]
        if len(images) > 0:
            return True
            
    return False

# Helper function to load credentials dynamically
def load_admin_credentials():
    if os.path.exists(CREDENTIALS_FILE):
        try:
            with open(CREDENTIALS_FILE, 'r') as f:
                return json.load(f)
        except Exception:
            return None
    return None

if 'registered_clients' not in globals():
    registered_clients = {} 

if 'alerts_db' not in globals():
    alerts_db = []