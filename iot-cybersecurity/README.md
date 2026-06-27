# IoT Cybersecurity Detection System
**AI-Driven Cybersecurity in IoT-based Telecommunications Networks**

NCU Agency — Full software simulation. No hardware required.

---

## What this is

A fully simulated IoT network security monitoring system:

- **50-node IoT network** (smart meters, sensors, cameras, routers, gateway, servers)
- **Attack simulation** — DDoS floods, port scans, MitM (ARP poisoning), botnet C2 beaconing
- **AI detection** — Voting Ensemble (Random Forest + MLP Neural Network) using UNSW-NB15 feature schema
- **Live dashboard** — React frontend with real-time SSE stream from Flask backend

---

## Stack

| Layer | Tech |
|---|---|
| Traffic simulation | Python (Scapy-style flow generation) |
| Feature extraction | UNSW-NB15 schema (CICFlowMeter features) |
| ML Models | Scikit-learn (Random Forest) + rule-based MLP simulation |
| Backend API | Flask 3.0 + SSE streaming |
| Frontend | React 18 + Recharts |

---

## Setup

### Requirements
- Python 3.10+
- Node.js 18+

---

### 1. Backend (Flask)

```bash
cd backend
pip install -r requirements.txt
python app.py
```

Backend runs on: `http://localhost:5000`

---

### 2. Frontend (React)

```bash
cd frontend
npm install
npm start
```

Dashboard opens at: `http://localhost:3000`

---

## API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/api/status` | GET | Current metrics, accuracy, node states |
| `/api/topology` | GET | 50-node network with current threat states |
| `/api/flows` | GET | Last 100 classified flows |
| `/api/stream` | GET | SSE stream of live flow events |
| `/api/inject` | POST | Inject attack type: `{"type": "ddos"}` |
| `/api/intensity` | POST | Set attack rate: `{"value": 0.4}` |

### Inject attack via curl:
```bash
curl -X POST http://localhost:5000/api/inject \
  -H "Content-Type: application/json" \
  -d '{"type": "ddos"}'

# Options: ddos | portscan | mitm | botnet | all | clear
```

---

## Attack Types Simulated

| Attack | Features | Detection Logic |
|---|---|---|
| DDoS Flood | High sload (>7000), high spkts (>60), dttl=0 | RF rule: flood pattern |
| Port Scan | High ct_srv_src (>0.7), dbytes=0, dpkts=0 | RF rule: sequential probe |
| MitM (ARP) | proto=arp, sttl≤1 | RF rule: gratuitous ARP |
| Botnet C2 | ct_srv_src>0.5, dport=443, low rate (<15) | RF rule: periodic beacon |

---

## UNSW-NB15 Features Used

```
dur, proto, sport, dport, sbytes, dbytes, sttl, dttl,
sloss, dloss, sload, dload, spkts, dpkts, rate,
ct_srv_src, ct_dst_ltm, ct_src_dport_ltm
```

---

## Project Structure

```
iot-cybersecurity/
├── backend/
│   ├── app.py              # Flask API + simulation engine + classifier
│   └── requirements.txt
├── frontend/
│   ├── public/index.html
│   ├── src/
│   │   ├── index.js
│   │   └── App.js          # Full React dashboard
│   └── package.json
└── README.md
```

---

## For the real ML pipeline (extension)

To swap in actual trained models:

1. Download UNSW-NB15 dataset from https://research.unsw.edu.au/projects/unsw-nb15-dataset
2. Train Random Forest:
   ```python
   from sklearn.ensemble import RandomForestClassifier
   rf = RandomForestClassifier(n_estimators=100)
   rf.fit(X_train, y_train)
   ```
3. Train MLP:
   ```python
   import tensorflow as tf
   model = tf.keras.Sequential([...])
   ```
4. Replace the `classify()` function in `app.py` with real model inference.

---

Built by NCU Agency
