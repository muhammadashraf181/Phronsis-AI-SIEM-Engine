import cv2
import mediapipe as mp
import numpy as np
import os
from config import DATASET_DIR

mp_face_detection = mp.solutions.face_detection
mp_face_mesh = mp.solutions.face_mesh

def capture_admin_dataset():
    """Captures 100 images from webcam for Admin Face Registration."""
    cap = cv2.VideoCapture(0)
    count = 0
    
    with mp_face_detection.FaceDetection(model_selection=0, min_detection_confidence=0.6) as face_detection:
        while cap.isOpened():
            ret, frame = cap.read()
            if not ret:
                break
                
            rgb_frame = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
            results = face_detection.process(rgb_frame)
            
            if results.detections:
                count += 1
                img_path = os.path.join(DATASET_DIR, f"admin_face_{count}.jpg")
                cv2.imwrite(img_path, frame)
                
                for detection in results.detections:
                    bboxC = detection.location_data.relative_bounding_box
                    ih, iw, ic = frame.shape
                    bbox = int(bboxC.xmin * iw), int(bboxC.ymin * ih), \
                           int(bboxC.width * iw), int(bboxC.height * ih)
                    cv2.rectangle(frame, bbox, (0, 255, 0), 2)
            
            cv2.putText(frame, f"Captured: {count}/100", (10, 30), 
                        cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 255, 0), 2)
            cv2.imshow("Registering Admin Face - Keep Moving Slowly", frame)
            
            if cv2.waitKey(1) & 0xFF == ord('q') or count >= 100:
                break
                
    cap.release()
    cv2.destroyAllWindows()
    return count >= 100

def get_face_signature(image):
    """Generates a mathematical geometry signature of the face using landmarks."""
    with mp_face_mesh.FaceMesh(static_image_mode=True, max_num_faces=1, refine_landmarks=True) as face_mesh:
        rgb_img = cv2.cvtColor(image, cv2.COLOR_BGR2RGB)
        results = face_mesh.process(rgb_img)
        if results.multi_face_landmarks:
            landmarks = results.multi_face_landmarks[0].landmark
            # Extract normalized coordinates of key facial features
            coords = np.array([[lm.x, lm.y, lm.z] for lm in landmarks])
            # Center the coordinates around the nose bridge to make it position-independent
            coords -= np.mean(coords, axis=0)
            return coords
    return None

def verify_admin_face_2fa():
    """
    Compares live face directly against the saved 100 images dataset.
    Returns True ONLY if the face matches the registered admin metrics.
    """
    cap = cv2.VideoCapture(0)
    if not cap.isOpened():
        return False
        
    live_frame = None
    for _ in range(5):
        ret, frame = cap.read()
        if ret:
            live_frame = frame
    cap.release()
    
    if live_frame is None:
        return False
        
    live_signature = get_face_signature(live_frame)
    if live_signature is None:
        return False # No face or invalid geometry in front of camera
        
    dataset_files = [f for f in os.listdir(DATASET_DIR) if f.endswith('.jpg')]
    if not dataset_files:
        return False # No admin registered yet
        
    match_scores = []
    
    # Check against a sample of registered images for quick verification
    sample_size = min(20, len(dataset_files))
    sampled_files = np.random.choice(dataset_files, sample_size, replace=False)
    
    for f_name in sampled_files:
        saved_img = cv2.imread(os.path.join(DATASET_DIR, f_name))
        saved_signature = get_face_signature(saved_img)
        
        if saved_signature is not None:
            distance = np.linalg.norm(live_signature - saved_signature)
            match_scores.append(distance)
            
    if not match_scores:
        return False
        
    min_distance = np.min(match_scores)
    if min_distance < 0.40:
        return True 
        
    return False 

def check_live_face():
    """Wrapper function used by the background monitor script."""
    return verify_admin_face_2fa()