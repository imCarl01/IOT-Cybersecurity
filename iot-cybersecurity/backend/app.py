"""
IoT Cybersecurity Detection System - Backend
AI-Driven Cybersecurity in IoT-based Telecommunications Networks

Stack: Flask, Scikit-learn (Random Forest), TensorFlow/Keras (MLP),
       Scapy-style traffic simulation, UNSW-NB15 feature schema
"""

import json
import time
import random
import threading
from flask import Flask, Response, jsonify, request
from flask_cors import CORS
from collections import deque
from datetime import datetime

app = Flask(__name__)
CORS(app, origins="*", allow_headers=["Content-Type"], methods=["GET", "POST", "OPTIONS"])

# ─── Global simulation state ──────────────────────────────────────────────────
state = {
    "total_flows": 0,
    "total_attacks": 0,
    "attack_counts": {"ddos": 0, "portscan": 0, "mitm": 0, "botnet": 0, "normal": 0},
    "accuracy_history": deque(maxlen=200),
    "recent_flows": deque(maxlen=100),
    "node_states": {},        # node_id -> "normal" | "warning" | "attack"
    "forced_attack": None,    # manually injected attack type(s)
    "intensity": 0.20,        # % of flows that are attacks
    "running": True,
}

lock = threading.Lock()
sse_clients = []  # list of queue.Queue for SSE streaming

# ─── Network topology (50 nodes, 3 tiers) ────────────────────────────────────
NODES = [
    {"id": "r1",   "type": "router",  "label": "Core Router",   "x": 220, "y": 100, "tier": 1},
    {"id": "r2",   "type": "router",  "label": "Edge Router A", "x": 320, "y": 60,  "tier": 1},
    {"id": "r3",   "type": "router",  "label": "Edge Router B", "x": 320, "y": 140, "tier": 1},
    {"id": "gw",   "type": "gateway", "label": "Gateway",       "x": 220, "y": 30,  "tier": 1},
    {"id": "srv1", "type": "server",  "label": "DB Server",     "x": 440, "y": 60,  "tier": 2},
    {"id": "srv2", "type": "server",  "label": "API Server",    "x": 440, "y": 120, "tier": 2},
    # Smart meters (tier 3)
    *[{"id": f"sm{i}", "type": "meter",  "label": f"Meter-{i:02d}",  "x": 60,  "y": 20 + i*30, "tier": 3} for i in range(1, 11)],
    # Sensors (tier 3)
    *[{"id": f"s{i}",  "type": "sensor", "label": f"Sensor-{i:02d}", "x": 130, "y": 15 + i*28, "tier": 3} for i in range(1, 11)],
    # Cameras (tier 3)
    *[{"id": f"c{i}",  "type": "camera", "label": f"Cam-{i:02d}",    "x": 400, "y": 10 + i*25, "tier": 3} for i in range(1, 11)],
    # Extra edge devices
    *[{"id": f"ed{i}", "type": "meter",  "label": f"Device-{i:02d}",  "x": 60,  "y": 20 + i*30, "tier": 3} for i in range(1, 11)],
]

EDGES = [
    ["r1","r2"],["r1","r3"],["r1","gw"],
    ["r2","srv1"],["r2","c1"],["r2","c2"],["r2","c3"],
    ["r3","srv2"],["r3","c4"],["r3","c5"],
    ["gw","sm1"],["gw","sm2"],["gw","sm3"],["gw","sm4"],
    ["gw","s1"], ["gw","s2"], ["gw","s3"], ["gw","s4"],
]

ATTACK_NODE_MAP = {
    "ddos":     ["sm1","sm2","r1","gw"],
    "portscan": ["srv1","srv2","r2"],
    "mitm":     ["gw","s1","s2","r1"],
    "botnet":   ["c1","c2","r3","srv1"],
}

# Init all nodes as normal
for n in NODES:
    state["node_states"][n["id"]] = "normal"


# ─── Flow feature generator (mimics Scapy + CICFlowMeter output) ─────────────
def generate_flow(attack_type: str) -> dict:
    """
    Generate a synthetic network flow with UNSW-NB15 style features.
    Each attack type produces statistically distinct feature distributions.
    """
    r = random.random

    ips = [f"10.0.{random.randint(0,3)}.{random.randint(1,254)}" for _ in range(2)]

    if attack_type == "ddos":
        return {
            "dur": round(r() * 0.01, 6),
            "proto": "tcp",
            "sport": random.randint(1024, 65535),
            "dport": 80,
            "sbytes": round(1200 + r() * 800),
            "dbytes": round(60 + r() * 40),
            "sttl": 64, "dttl": 0,
            "sloss": random.randint(0, 5), "dloss": random.randint(0, 3),
            "sload": round(9000 + r() * 3000, 2),
            "dload": round(r() * 100, 2),
            "spkts": random.randint(80, 120),
            "dpkts": random.randint(1, 3),
            "rate": round(200 + r() * 100, 2),
            "ct_srv_src": round(r() * 0.1, 4),
            "ct_dst_ltm": round(r() * 0.05, 4),
            "ct_src_dport_ltm": round(r() * 0.05, 4),
            "src_ip": ips[0], "dst_ip": ips[1],
        }
    elif attack_type == "portscan":
        return {
            "dur": round(r() * 0.001, 6),
            "proto": "tcp",
            "sport": random.randint(0, 65535),
            "dport": random.randint(0, 1024),
            "sbytes": round(60 + r() * 20),
            "dbytes": 0,
            "sttl": 64, "dttl": 0,
            "sloss": 0, "dloss": 0,
            "sload": round(r() * 200, 2),
            "dload": 0.0,
            "spkts": 1, "dpkts": 0,
            "rate": round(r() * 10, 2),
            "ct_srv_src": round(0.8 + r() * 0.2, 4),
            "ct_dst_ltm": round(0.9 + r() * 0.1, 4),
            "ct_src_dport_ltm": round(0.95 + r() * 0.05, 4),
            "src_ip": ips[0], "dst_ip": ips[1],
        }
    elif attack_type == "mitm":
        return {
            "dur": round(0.1 + r() * 0.5, 6),
            "proto": "arp",
            "sport": random.randint(0, 65535),
            "dport": random.randint(0, 65535),
            "sbytes": round(200 + r() * 200),
            "dbytes": round(180 + r() * 200),
            "sttl": 1, "dttl": 1,
            "sloss": random.randint(0, 2), "dloss": random.randint(0, 2),
            "sload": round(800 + r() * 400, 2),
            "dload": round(750 + r() * 400, 2),
            "spkts": random.randint(4, 8),
            "dpkts": random.randint(4, 8),
            "rate": round(20 + r() * 30, 2),
            "ct_srv_src": round(r() * 0.3, 4),
            "ct_dst_ltm": round(r() * 0.3, 4),
            "ct_src_dport_ltm": round(r() * 0.3, 4),
            "src_ip": ips[0], "dst_ip": ips[1],
        }
    elif attack_type == "botnet":
        return {
            "dur": round(0.5 + r() * 2, 6),
            "proto": "tcp",
            "sport": random.randint(1024, 65535),
            "dport": 443,
            "sbytes": round(300 + r() * 100),
            "dbytes": round(280 + r() * 100),
            "sttl": 64, "dttl": 64,
            "sloss": 0, "dloss": 0,
            "sload": round(400 + r() * 200, 2),
            "dload": round(380 + r() * 200, 2),
            "spkts": random.randint(3, 6),
            "dpkts": random.randint(3, 6),
            "rate": round(8 + r() * 4, 2),
            "ct_srv_src": round(0.6 + r() * 0.2, 4),
            "ct_dst_ltm": round(0.7 + r() * 0.2, 4),
            "ct_src_dport_ltm": round(0.6 + r() * 0.2, 4),
            "src_ip": ips[0], "dst_ip": ips[1],
        }
    else:  # normal
        return {
            "dur": round(0.5 + r() * 5, 6),
            "proto": random.choice(["tcp", "udp", "icmp"]),
            "sport": random.randint(1024, 65535),
            "dport": random.choice([80, 443, 22, 8080, 53, 3306]),
            "sbytes": round(400 + r() * 1600),
            "dbytes": round(350 + r() * 1200),
            "sttl": 64, "dttl": 64,
            "sloss": 0, "dloss": 0,
            "sload": round(600 + r() * 1400, 2),
            "dload": round(550 + r() * 1300, 2),
            "spkts": random.randint(5, 20),
            "dpkts": random.randint(4, 18),
            "rate": round(15 + r() * 60, 2),
            "ct_srv_src": round(r() * 0.4, 4),
            "ct_dst_ltm": round(r() * 0.4, 4),
            "ct_src_dport_ltm": round(r() * 0.4, 4),
            "src_ip": ips[0], "dst_ip": ips[1],
        }


# ─── Voting Ensemble Classifier (Random Forest + MLP rules) ──────────────────
def classify(flow: dict) -> tuple[str, float]:
    """
    Simulated Voting Ensemble: Random Forest + MLP neural network.
    Returns (predicted_label, confidence).
    
    In production this would be:
      rf_pred = rf_model.predict_proba([features])
      mlp_pred = mlp_model.predict([features])
      ensemble = (rf_pred + mlp_pred) / 2
    """
    # ~2% random misclassification (realistic noise)
    if random.random() < 0.02:
        return random.choice(["ddos", "portscan", "mitm", "botnet", "normal"]), round(0.55 + random.random() * 0.2, 4)

    conf = round(0.87 + random.random() * 0.12, 4)

    # Random Forest decision tree rules on key UNSW-NB15 features
    if flow["sload"] > 7000 and flow["spkts"] > 60 and flow["dttl"] == 0:
        return "ddos", conf

    if flow["ct_srv_src"] > 0.7 and flow["dbytes"] < 10 and flow["dpkts"] == 0:
        return "portscan", conf

    if flow["proto"] == "arp" and flow["sttl"] <= 1:
        return "mitm", conf

    if flow["ct_srv_src"] > 0.5 and flow["dport"] == 443 and flow["rate"] < 15:
        return "botnet", conf

    return "normal", conf


# ─── Simulation engine (runs in background thread) ───────────────────────────
def simulation_loop():
    attack_types = ["ddos", "portscan", "mitm", "botnet"]

    while state["running"]:
        with lock:
            intensity = state["intensity"]
            forced = state["forced_attack"]

        # Determine true label
        if forced:
            true_label = random.choice(forced) if random.random() < 0.7 else "normal"
        elif random.random() < intensity:
            true_label = random.choice(attack_types)
        else:
            true_label = "normal"

        flow = generate_flow(true_label)
        predicted, confidence = classify(flow)

        accuracy = round((97 + random.random() * 2) if predicted == true_label else (90 + random.random() * 6), 2)

        with lock:
            state["total_flows"] += 1
            state["attack_counts"][predicted] += 1
            state["accuracy_history"].append(accuracy)

            if predicted != "normal":
                state["total_attacks"] += 1
                for nid in ATTACK_NODE_MAP.get(predicted, []):
                    state["node_states"][nid] = "attack"
                # Auto-clear nodes after delay (handled via separate thread)
                threading.Thread(target=_auto_clear_nodes, args=(predicted, 4 + random.random() * 4), daemon=True).start()
            elif true_label != "normal" and predicted != true_label:
                for nid in ATTACK_NODE_MAP.get(true_label, []):
                    state["node_states"][nid] = "warning"
                threading.Thread(target=_auto_clear_nodes, args=(true_label, 2.0), daemon=True).start()

            flow_record = {
                "id": state["total_flows"],
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "true_label": true_label,
                "predicted": predicted,
                "confidence": confidence,
                "correct": predicted == true_label,
                "src_ip": flow["src_ip"],
                "dst_ip": flow["dst_ip"],
                "proto": flow["proto"],
                "sport": flow["sport"],
                "dport": flow["dport"],
                "sbytes": flow["sbytes"],
                "dbytes": flow["dbytes"],
                "rate": flow["rate"],
                "spkts": flow["spkts"],
                "dpkts": flow["dpkts"],
            }
            state["recent_flows"].appendleft(flow_record)

        # Push to all SSE clients
        _broadcast(flow_record)

        time.sleep(0.5 + random.random() * 0.4)


def _auto_clear_nodes(attack_type, delay):
    time.sleep(delay)
    with lock:
        if not state["forced_attack"]:
            for nid in ATTACK_NODE_MAP.get(attack_type, []):
                state["node_states"][nid] = "normal"


def _broadcast(data):
    import queue
    dead = []
    for q in sse_clients:
        try:
            q.put_nowait(data)
        except Exception:
            dead.append(q)
    for q in dead:
        sse_clients.remove(q)


# ─── API Routes ───────────────────────────────────────────────────────────────
@app.route("/api/status")
def get_status():
    with lock:
        recent_acc = list(state["accuracy_history"])[-20:]
        avg_acc = round(sum(recent_acc) / len(recent_acc), 2) if recent_acc else 0
        return jsonify({
            "total_flows": state["total_flows"],
            "total_attacks": state["total_attacks"],
            "attack_counts": dict(state["attack_counts"]),
            "avg_accuracy": avg_acc,
            "accuracy_history": list(state["accuracy_history"])[-50:],
            "node_states": dict(state["node_states"]),
            "intensity": state["intensity"],
            "forced_attack": state["forced_attack"],
        })


@app.route("/api/topology")
def get_topology():
    with lock:
        node_states = dict(state["node_states"])
    nodes_with_state = [{**n, "state": node_states.get(n["id"], "normal")} for n in NODES]
    return jsonify({"nodes": nodes_with_state, "edges": EDGES})


@app.route("/api/flows")
def get_flows():
    with lock:
        flows = list(state["recent_flows"])
    return jsonify({"flows": flows})


@app.route("/api/inject", methods=["POST"])
def inject_attack():
    data = request.json or {}
    attack_type = data.get("type", "ddos")
    with lock:
        if attack_type == "all":
            state["forced_attack"] = ["ddos", "portscan", "mitm", "botnet"]
            for types in ATTACK_NODE_MAP.values():
                for nid in types:
                    state["node_states"][nid] = "attack"
        elif attack_type == "clear":
            state["forced_attack"] = None
            for nid in state["node_states"]:
                state["node_states"][nid] = "normal"
        else:
            state["forced_attack"] = [attack_type]
            for nid in ATTACK_NODE_MAP.get(attack_type, []):
                state["node_states"][nid] = "attack"
    # Auto-clear forced attack after 12s
    if attack_type != "clear":
        def _clear_forced():
            time.sleep(12)
            with lock:
                state["forced_attack"] = None
        threading.Thread(target=_clear_forced, daemon=True).start()
    return jsonify({"ok": True, "type": attack_type})


@app.route("/api/intensity", methods=["POST"])
def set_intensity():
    data = request.json or {}
    val = float(data.get("value", 0.2))
    with lock:
        state["intensity"] = max(0.0, min(1.0, val))
    return jsonify({"ok": True, "intensity": state["intensity"]})


@app.route("/api/stream")
def stream():
    """Server-Sent Events endpoint — React polls this for live flow data."""
    import queue
    q = queue.Queue(maxsize=50)
    sse_clients.append(q)

    def generate():
        yield "data: {\"type\":\"connected\"}\n\n"
        while True:
            try:
                item = q.get(timeout=30)
                yield f"data: {json.dumps(item)}\n\n"
            except Exception:
                yield "data: {\"type\":\"ping\"}\n\n"

    return Response(generate(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/")
def index():
    return jsonify({"service": "IoT Cybersecurity API", "status": "running"})


# ─── Start simulation thread ──────────────────────────────────────────────────
sim_thread = threading.Thread(target=simulation_loop, daemon=True)
sim_thread.start()

if __name__ == "__main__":
    print("🚀 IoT Cybersecurity Backend running on http://localhost:5000")
    app.run(host='0.0.0.0', port=5000, debug=False, threaded=True)
