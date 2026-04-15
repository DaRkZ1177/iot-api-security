from sklearn.ensemble import IsolationForest
import numpy as np

model = IsolationForest(contamination=0.1)

# Train with normal behavior
normal_data = np.array([
    [1, 5],
    [2, 6],
    [1, 4],
    [2, 5],
    [1, 6]
])

model.fit(normal_data)

def detect_anomaly(req_per_sec, req_window):

    prediction = model.predict([[req_per_sec, req_window]])

    return prediction[0] == -1
