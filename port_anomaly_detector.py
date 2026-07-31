


#import socket for TCP connection attempts
import socket
#import time for toming how long a connection takes
import time
#import csv for writing and reading the dataset
import csv
#random for generating synthetic data
import random
#datetime for timestamps
from datetime import datetime

from sklearn.ensemble import IsolationForest  # non-stdlib

#Target list
SAFE_TARGETS = [
    "127.0.0.1",     # localhost (safe, owned by you)
    "192.0.2.1",     # TEST-NET-1 (documentation)
    "198.51.100.1",  # TEST-NET-2 (documentation)
    "203.0.113.1",   # TEST-NET-3 (documentation)
]
#192.0.2.1
TARGET = SAFE_TARGETS[0]
#scan 1-1024 ports
PORTS = list(range(1, 101))  # keep small for class
# each connection attempt waits up to a quarter second
TIMEOUT_SEC = 0.25
#where the data will be saved
OUT_CSV = "port_dataset.csv"

# If scanning yields fewer than this many rows (or none open), auto-generate synthetic
MIN_ROWS_REQUIRED = 200


def tcp_probe(target: str, port: int, timeout: float) -> tuple[int, float]:
    """
    Returns: (is_open_int, rtt_ms)
    Uses TCP connect() timing as a simple measurable feature.
    """
    #Create a TCP connection endpoint
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    #timeout
    sock.settimeout(timeout)
    #start timer
    start = time.perf_counter()
    #attempt the connection
    try:
        code = sock.connect_ex((target, port))  # 0 means open
        is_open = 1 if code == 0 else 0
        rtt_ms = (time.perf_counter() - start) * 1000.0
        return is_open, rtt_ms
    #assumes port closed
    except Exception:
        rtt_ms = (time.perf_counter() - start) * 1000.0
        return 0, rtt_ms
    finally:
        sock.close()


def run_scan(target: str, ports: list[int]) -> list[dict]:   #stores each port scan in dict
    ts = datetime.now().isoformat(timespec="seconds")
    rows = []
    for p in ports: #goes through all ports (1024)
        is_open, rtt_ms = tcp_probe(target, p, TIMEOUT_SEC)
        rows.append(
# Create a data row
            {
                "timestamp": ts,
                "target": target,
                "port": p,
                "is_open": is_open,
                "rtt_ms": round(rtt_ms, 3),
                "source": "scan",
            }
        )
    return rows

#creates 800 rows of simulated scan data.
def gen_synthetic(n: int = 800, seed: int = 7) -> list[dict]:
    """
    Synthetic dataset that resembles port scans:
    - Most ports closed
    - A small set of 'normally open' ports
    - Injects a few anomalies: weird open ports and RTT spikes
    """
    #set random seed
    random.seed(seed)
    #ts for generated synthetic dataset
    ts = datetime.now().isoformat(timespec="seconds")
    #set commonly opened ports to list (https, ssh, http)
    normal_open = {22, 80, 443, 8080}  # common demo ports (synthetic assumption)
    #list for generated dataset
    rows = []

    for _ in range(n):
        port = random.randint(1, 1024)

        # Base open probability
        if port in normal_open:
            is_open = 1 if random.random() < 0.85 else 0 #85% chance to open common port
            base_rtt = random.uniform(5, 40)  # 5-40 ms base response time
        else:
            is_open = 1 if random.random() < 0.02 else 0   #2% chance to open
            base_rtt = random.uniform(20, 220)  # close rt take longer
#random
        rtt = base_rtt + random.uniform(-2, 8)
#date set
        rows.append(
            {
                "timestamp": ts,
                "target": "SYNTHETIC",
                "port": port,
                "is_open": is_open,
                "rtt_ms": round(max(rtt, 0.5), 3),
                "source": "synthetic",
            }
        )

    # Inject anomalies
    for _ in range(max(10, n // 40)):   # 2-3% will be anomalies (unexpected open ports, very high RTT)
        port = random.randint(1, 1024)
        rows.append(
            {
                "timestamp": ts,
                "target": "SYNTHETIC",
                "port": port,
                "is_open": 1,  # unexpected open
                "rtt_ms": round(random.uniform(300, 1200), 3),  # spike
                "source": "synthetic_anomaly",
            }
        )

    return rows

#create spreadsheet
def write_csv(path: str, rows: list[dict]) -> None:
    #create columns
    fieldnames = ["timestamp", "target", "port", "is_open", "rtt_ms", "source"]
    #open file for writing
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

#for spreadsheet
def load_features(path: str) -> tuple[list[list[float]], list[dict]]:
    rows = []
    X = []
    with open(path, "r", newline="") as f:
        r = csv.DictReader(f)
        for row in r:
            # Features kept simple:
            # port number (scaled by /1024), is_open, rtt_ms (scaled)
            port = int(row["port"])
            is_open = int(row["is_open"])
            rtt = float(row["rtt_ms"])

            X.append([port / 1024.0, float(is_open), rtt / 1000.0])
            rows.append(row)
    return X, rows

#detects anomalys
def anomaly_detect_isoforest(csv_path: str, contamination: float = 0.03) -> list[tuple[dict, float]]:
    X, rows = load_features(csv_path)

    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=42,
    )
    model.fit(X)

    # decision_function: higher = more normal; lower = more anomalous
    scores = model.decision_function(X)
    preds = model.predict(X)  # -1 anomaly, 1 normal

    flagged = []
    for row, pred, score in zip(rows, preds, scores):
        if pred == -1:
            flagged.append((row, float(score)))

    # sort most anomalous first (lowest score)
    flagged.sort(key=lambda t: t[1])
    return flagged


def main():
    scan_rows = run_scan(TARGET, PORTS)

    # Decide whether to fall back to synthetic
    open_count = sum(r["is_open"] for r in scan_rows)
    if len(scan_rows) < MIN_ROWS_REQUIRED or open_count == 0:
        rows = gen_synthetic(n=max(800, MIN_ROWS_REQUIRED))
        reason = f"FALLBACK to synthetic (scan rows={len(scan_rows)}, open_ports={open_count})"
    else:
        rows = scan_rows
        reason = f"USING scan data (scan rows={len(scan_rows)}, open_ports={open_count})"

    write_csv(OUT_CSV, rows)
    print(reason)
    print(f"Dataset written: {OUT_CSV} (rows={len(rows)})")

    flagged = anomaly_detect_isoforest(OUT_CSV, contamination=0.03)
    print(f"\nIsolation Forest flagged {len(flagged)} anomalies. Showing top 15:\n")
    for row, score in flagged[:15]:
        print(
            f"score={score:.4f}  port={row['port']:>4}  open={row['is_open']}  "
            f"rtt_ms={row['rtt_ms']:>7}  source={row['source']}  target={row['target']}"
        )


if __name__ == "__main__":
    main()


#visualizations

# visualize_ports.py
import pandas as pd
import matplotlib.pyplot as plt
from sklearn.ensemble import IsolationForest

CSV_FILE = "port_dataset.csv"

# ---------- Load ----------
df = pd.read_csv(CSV_FILE)

df["port"] = df["port"].astype(int)
df["is_open"] = df["is_open"].astype(int)
df["rtt_ms"] = df["rtt_ms"].astype(float)

print("Rows:", len(df))
print("Sources:", df["source"].value_counts())

# ---------- Visualization 1: Open vs Closed ----------
plt.figure()
df["is_open"].value_counts().plot(kind="bar")
plt.title("Open vs Closed Ports")
plt.xlabel("0 = Closed, 1 = Open")
plt.ylabel("Count")
plt.tight_layout()
plt.savefig("open_closed_distribution.png")
plt.close()

# ---------- Visualization 2: RTT vs Port ----------
plt.figure()
plt.scatter(df["port"], df["rtt_ms"], s=8)
plt.title("Port Number vs Response Time")
plt.xlabel("Port")
plt.ylabel("RTT (ms)")
plt.tight_layout()
plt.savefig("port_vs_rtt.png")
plt.close()

# ---------- Visualization 3: Isolation Forest Anomalies ----------
# same features as main program
X = df[["port", "is_open", "rtt_ms"]].copy()
X["port"] = X["port"] / 1024
X["rtt_ms"] = X["rtt_ms"] / 1000

model = IsolationForest(contamination=0.03, random_state=42)
model.fit(X)
df["anomaly"] = model.predict(X)

plt.figure()
normal = df[df["anomaly"] == 1]
anom = df[df["anomaly"] == -1]

plt.scatter(normal["port"], normal["rtt_ms"], s=8, label="Normal")
plt.scatter(anom["port"], anom["rtt_ms"], s=20, label="Anomaly")

plt.title("Detected Anomalous Ports")
plt.xlabel("Port")
plt.ylabel("RTT (ms)")
plt.legend()
plt.tight_layout()
plt.savefig("anomalies.png")
plt.close()

print("\nCharts saved:")
print(" open_closed_distribution.png")
print(" port_vs_rtt.png")
print(" anomalies.png")
