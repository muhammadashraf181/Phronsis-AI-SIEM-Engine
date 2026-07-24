import cv2
import os
import time
from datetime import datetime

EVIDENCE_DIR = "evidence"
if not os.path.exists(EVIDENCE_DIR):
    os.makedirs(EVIDENCE_DIR)

def capture_unauthorized_person():
    """Webcam se us bande ki photo leta hai jisne login karne ki koshish ki."""
    cap = cv2.VideoCapture(0)
    if not cap.isOpened():
        return "Camera Access Failed"
        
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

def get_file_diff_evidence(file_path):
    """File mein kya change hua hai, uski aakhri lines utha kar deta hai."""
    try:
        if not os.path.exists(file_path):
            return "File was deleted."
            
        with open(file_path, 'r', errors='ignore') as f:
            lines = f.readlines()
            
        if lines:
            last_lines = "".join(lines[-3:])
            return f"--- Modified Content Snippet ---\n{last_lines}\n---------------------------------"
        return "File is empty or modified layout changes."
    except Exception as e:
        return f"Error reading file content: {str(e)}"