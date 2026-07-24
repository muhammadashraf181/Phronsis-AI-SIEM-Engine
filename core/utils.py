import socket
import uuid
import pyautogui
import os
from datetime import datetime
from config import ALERTS_DIR

def get_network_details():
    """Fetches the current machine's IP and MAC address."""
    hostname = socket.gethostname()
    try:
        ip_address = socket.gethostbyname(hostname)
    except:
        ip_address = "127.0.0.1"
        
    mac_num = hex(uuid.getnode()).replace('0x', '').upper()
    mac_address = '-'.join(mac_num[i:i+2] for i in range(0, len(mac_num), 2))
    
    return ip_address, mac_address

def take_desktop_screenshot(alert_type):
    """Captures a live desktop screenshot and returns the file path."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{alert_type}_{timestamp}.png"
    filepath = os.path.join(ALERTS_DIR, filename)
    
    try:
        ss = pyautogui.screenshot()
        ss.save(filepath)
        return filepath
    except Exception as e:
        print(f"Error capturing screenshot: {e}")
        return None