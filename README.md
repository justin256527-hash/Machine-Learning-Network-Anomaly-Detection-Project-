# Port Scan Anomaly Detection Using Isolation Forest

## Overview

This project is a Python-based network security tool that performs TCP port scanning, generates a dataset of scan results, and applies machine learning to detect anomalous network behavior using the Isolation Forest algorithm.

The project was developed as a cybersecurity demonstration to explore how unsupervised machine learning can be used for anomaly detection in network traffic.

---

## Features

- Performs TCP connection attempts on selected ports
- Measures connection response time (RTT)
- Records scan results into a CSV dataset
- Automatically generates synthetic data when insufficient scan data is available
- Detects anomalous ports using the Isolation Forest algorithm
- Produces visualizations of scan results and detected anomalies

---

## Technologies Used

- Python 3
- Socket Programming
- CSV Data Processing
- Pandas
- Matplotlib
- Scikit-learn
- Isolation Forest Machine Learning Algorithm

---

## Project Structure

```
project/
│
├── main.py
├── port_dataset.csv
├── open_closed_distribution.png
├── port_vs_rtt.png
├── anomalies.png
└── README.md
```

---

## How It Works

### 1. Port Scanning

The program performs TCP connection attempts using Python's socket library.

For each port it records:

- Port Number
- Open or Closed Status
- Round Trip Time (RTT)
- Timestamp
- Target Address

---

### 2. Dataset Creation

Scan results are saved into a CSV file.

If the scan produces too few samples or no open ports, the program automatically generates synthetic network traffic.

Synthetic data includes:

- Normal network behavior
- Common open ports
- Closed ports
- Artificial anomalies
- High latency connections

This creates a dataset suitable for machine learning demonstrations.

---

### 3. Feature Engineering

Each observation is converted into numerical features:

| Feature | Description |
|----------|-------------|
| Port Number | Normalized by dividing by 1024 |
| Open Status | Binary (0 = Closed, 1 = Open) |
| RTT | Response time normalized to seconds |

---

### 4. Anomaly Detection

The project uses the Isolation Forest algorithm from Scikit-learn.

Isolation Forest is an unsupervised machine learning algorithm that identifies observations that differ significantly from normal behavior.

The model assigns an anomaly score to every observation and flags the most unusual records.

---

### 5. Visualization

Three graphs are automatically generated:

## Results

### Open vs. Closed Ports

![](open_closed_distribution.png)

**Figure 1.** Distribution of open and closed ports identified during dataset generation. Most ports are closed, reflecting a typical network where only a limited number of services are exposed.

---

### Port Number vs. Response Time

![](port_vs_rtt.png)

**Figure 2.** Scatter plot showing TCP response time (RTT) for each scanned port. Most observations fall below 250 ms, while higher response times indicate potential anomalies.

---

### Isolation Forest Anomaly Detection

![](anomalies.png)

**Figure 3.** Results of the Isolation Forest model. Blue points represent normal network behavior, while orange points indicate observations classified as anomalous based on response time and port characteristics.

### Open vs Closed Ports

Displays the distribution of detected open and closed ports.

---

### Port Number vs RTT

Scatter plot showing response time for each scanned port.

---

### Isolation Forest Results

Visualizes normal observations and detected anomalies.

---

## Example Output

```
Isolation Forest flagged 24 anomalies.

score=-0.1674
port=443
open=1
rtt_ms=984.3
source=synthetic_anomaly
```

---

## Installation

Clone the repository

```bash
git clone https://github.com/yourusername/port-anomaly-detector.git
```

Install dependencies

```bash
pip install pandas matplotlib scikit-learn
```

---

## Running the Project

Execute:

```bash
python main.py
```

The program will

- Scan the configured target
- Generate the dataset
- Run Isolation Forest
- Display detected anomalies
- Save the CSV file

---

To generate visualizations:

```bash
python visualize_ports.py
```

The following figures will be created:

- open_closed_distribution.png
- port_vs_rtt.png
- anomalies.png

---

## Safety

This project is intended for educational purposes.

The default target is localhost (`127.0.0.1`) along with RFC 5737 documentation addresses to avoid scanning unauthorized systems.

Always obtain permission before scanning networks you do not own.

---

## Future Improvements

- Support UDP scanning
- Add Nmap integration
- Export anomaly reports as PDF
- Real-time monitoring
- Interactive dashboard using Streamlit
- Compare Isolation Forest with Local Outlier Factor and One-Class SVM
- Add configurable scanning profiles



---

## Skills Demonstrated

- Python Programming
- Socket Programming
- Network Security Fundamentals
- TCP/IP
- Machine Learning
- Isolation Forest
- Data Analysis
- CSV Processing
- Data Visualization
- Cybersecurity
