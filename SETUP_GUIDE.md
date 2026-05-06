# DPDP & SEBI Compliance System - Setup Guide

This guide provides instructions on how to set up and run the Compliance System on both Windows and Kali Linux.

---

## 🪟 Windows Setup

### 1. Prerequisites
* Install [Python 3.12+](https://www.python.org/downloads/) (Make sure to check "Add Python to PATH" during installation).

### 2. Installation
Open Command Prompt or PowerShell in the project directory:
```powershell
# Install required dependencies
pip install -r requirements.txt
```

### 3. Firewall Configuration (Crucial for Network Access)
To allow other devices on your network to access the interface, run this in **PowerShell as Administrator**:
```powershell
New-NetFirewallRule -DisplayName "Flask Port 5000" -Direction Inbound -LocalPort 5000 -Protocol TCP -Action Allow
```

### 4. Running the Application
```powershell
python app.py
```
Access at: `http://localhost:5000` or `http://<YOUR_IP>:5000`

---

## 🐉 Kali Linux Setup

### 1. Prerequisites
Open your terminal and install Python, Pip, and Virtual Environment tools:
```bash
sudo apt update
sudo apt install python3 python3-pip python3-venv -y
```

### 2. Isolation & Installation (Recommended)
Set up a virtual environment to avoid system-level conflicts:
```bash
# Create virtual environment
python3 -m venv venv

# Activate it
source venv/bin/activate

# Install dependencies
pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Running the Application
```bash
# With virtual environment active:
python3 app.py
```
Access at: `http://localhost:5000` or `http://<YOUR_KALI_IP>:5000`

---

## 📁 Project Structure Notes
*   **`app.py`**: The main Flask backend server.
*   **`index.html`**: The frontend dashboard.
*   **`device_audit_scripts/`**: Contains the scripts (`.bat` for Windows, `.sh` for Linux) that you download and run on devices to generate compliance JSON files.
*   **`uploads/`**: Directory where uploaded files are temporarily stored for analysis.

## 🛠️ Troubleshooting
*   **Port 5000 already in use?** You can change the port in the last line of `app.py`.
*   **ModuleNotFoundError?** Ensure you ran `pip install -r requirements.txt` and (on Linux) that your virtual environment is active.
*   **JSON Audit file not analyzing?** Ensure you use the latest version of the audit scripts from the `device_audit_scripts` folder.
