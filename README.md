# DPDP & SEBI Compliance Checker

A comprehensive compliance checking system designed to help organizations ensure their data practices comply with India's Digital Personal Data Protection (DPDP) Act, 2023 and Securities and Exchange Board of India (SEBI) regulations.

## 📋 Overview

This system provides automated compliance assessment for:
- **DPDP Act, 2023**: India's data protection law regulating personal data processing
- **SEBI Regulations**: Including ICDR (Issue of Capital and Disclosure Requirements) and LODR (Listing Obligations and Disclosure Requirements)

The system analyzes CSV datasets to identify personal/sensitive data fields, checks compliance against regulatory requirements, provides risk assessments, and generates actionable recommendations.

## 📸 Screenshots

### Main Dashboard
![Main Dashboard](Screenshots/main.png)

### Data Analysis Sample
![Data Analysis Sample](Screenshots/sample.png)

### Compliance Report
![Compliance Report](Screenshots/report.png)


## 🌟 Key Features

### Dual Compliance Assessment
- **DPDP Compliance**: Checks against all 15 sections of the DPDP Act, 2023
- **SEBI Compliance**: Evaluates eligibility requirements, financial disclosures, capital structure, board composition, and more
- **Combined Assessment**: Option to run both compliance checks simultaneously

### Intelligent Data Analysis
- Automatic identification of personal data fields (names, IDs, contact info, etc.)
- Detection of sensitive personal data categories (health, financial, biometric, etc.)
- Financial data field recognition for SEBI compliance
- Data type analysis and statistical summaries

### Risk Analysis & Reporting
- Risk level assessment (Low, Medium, High, Critical)
- Detailed compliance issue identification
- Penalty applicability analysis
- Comprehensive recommendations for improvement
- Interactive dashboard with visual analytics

### Device Audit Capability
- Specialized audit scripts for Windows and Linux systems
- Endpoint security and compliance checking
- JSON audit file generation for analysis

### Professional Report Generation
- Multiple export formats (PDF, Excel, Text)
- Detailed compliance breakdowns
- Executive summaries and technical details

## 🏗️ Project Structure

```
.
├── app.py                 # Main Flask backend server
├── index.html             # Frontend dashboard interface
├── app.js                 # Frontend JavaScript logic
├── styles.css             # Styling for the web interface
├── requirements.txt       # Python dependencies
├── Dockerfile             # Docker container configuration
├── docker-compose.yml     # Docker Compose setup
├── audit_database.py      # Audit trail management
├── dpdp_rules.py          # DPDP Act compliance rules engine
├── sebi_rules.py          # SEBI regulations compliance engine
├── report_generator.py    # Report generation utilities
├── SETUP_GUIDE.md         # Detailed setup instructions
├── DEVICE_AUDIT_DOCUMENTATION.md # Device audit script documentation
├── device_audit_scripts/  # OS-specific audit scripts
│   ├── linux_dpdp_audit.sh
│   └── windows_dpdp_audit.bat
├── uploads/               # Temporary file storage
├── compliance_audit.db    # SQLite audit database
└── sample datasets/       # Compliance test datasets
    ├── DPDP_Compliance_Dataset/
    ├── SEBI_Compliance_Dataset/
    └── BOTH_Compliance_Dataset/
```

## 🚀 Quick Start

### Prerequisites
- Python 3.12 or higher
- pip (Python package manager)
- Git (optional, for cloning)

### Installation

1. **Clone or download the repository**
   ```bash
   git clone <repository-url>
   cd NEW_DPDP
   ```

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the application**
   ```bash
   python app.py
   ```

4. **Access the interface**
   Open your web browser and navigate to:
   - Local access: `http://localhost:5000`
   - Network access: `http://<YOUR_IP_ADDRESS>:5000`

### Docker Deployment

1. **Build and run with Docker Compose**
   ```bash
   docker-compose up --build
   ```

2. **Access the application**
   - `http://localhost:5000` or `http://<YOUR_IP_ADDRESS>:5000`

## 🔧 Configuration

### Firewall Setup (Windows)
To allow network access to the application:
```powershell
New-NetFirewallRule -DisplayName "Flask Port 5000" -Direction Inbound -LocalPort 5000 -Protocol TCP -Action Allow
```

### Port Configuration
To change the default port (5000), edit the last line in `app.py`:
```python
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)  # Change port number as needed
```

## 📖 Usage Guide

### Web Interface
1. **Select Compliance Type**
   - DPDP Act: Data protection compliance check
   - SEBI Regulations: IPO and listing compliance check
   - Both: Combined compliance assessment
   - Device Audit: Analyze device audit JSON files

2. **Upload Data**
   - Click "Browse Files" or drag-and-drop a CSV file (max 50MB)
   - Alternatively, use the API fetch option to retrieve data directly

3. **View Results**
   - Overall compliance score with risk level indicator
   - Detailed breakdown by compliance categories
   - Identified personal and sensitive data fields
   - Compliance issues and violations
   - Actionable recommendations
   - Interactive charts and analytics

4. **Generate Reports**
   - Download results in PDF, Excel, or text format
   - Share compliance findings with stakeholders

### Device Audit Process
1. Download the appropriate audit script from the Device Audit section:
   - Linux: `linux_dpdp_audit.sh`
   - Windows: `windows_dpdp_audit.bat`

2. Run the script with appropriate privileges:
   - Linux: `sudo bash linux_dpdp_audit.sh`
   - Windows: Run as Administrator

3. Upload the generated JSON audit file for compliance analysis

## 📊 Supported Data Formats

- **Primary Format**: CSV files with headers
- **Device Audit**: JSON files generated by audit scripts
- **API Fetch**: JSON data from REST endpoints

## 🛠️ Technology Stack

### Backend
- **Python 3.12+**: Core programming language
- **Flask**: Web framework
- **Pandas**: Data manipulation and analysis
- **NumPy**: Numerical computing
- **Flask-CORS**: Cross-origin resource handling
- **Werkzeug**: Security utilities

### Frontend
- **HTML5**: Markup structure
- **CSS3**: Styling and responsive design
- **JavaScript**: Client-side interactivity
- **Chart.js**: Data visualization
- **Font Awesome**: Icons
- **Google Fonts**: Typography

### Data Storage
- **SQLite**: Audit trail database (`compliance_audit.db`)
- **Filesystem**: Temporary file uploads (`uploads/` directory)

## 📋 Compliance Frameworks

### DPDP Act, 2023 Sections Covered
1. Preliminary
2. Obligations of Data Fiduciary
3. Consent Requirements
4. Notice Requirements
5. Data Principal Rights
6. Sensitive Personal Data Handling
7. Children's Data Protection
8. Cross-Border Data Transfer
9. Data Protection Officer Requirements
10. Data Audit Requirements
11. Data Breach Notification
12. Grievance Redressal
13. Appeals and Penalties
14. Miscellaneous

### SEBI Regulations Covered
- **ICDR Regulations 2018**:
  - Eligibility Requirements for IPO
  - Financial Disclosures
  - Capital Structure Requirements
  - Use of Proceeds
  - Material Documents

- **LODR Regulations 2015**:
  - Board Composition and Committees
  - Disclosure Requirements
  - Audit Requirements
  - Corporate Governance
  - Legal Compliance

## 📁 Sample Datasets

The project includes sample datasets for testing:
- **DPDP Samples**: Basic customer data, healthcare records, financial transactions, employee database
- **SEBI Samples**: Basic company data, high/medium/low compliance scenarios
- **Combined Samples**: Complete datasets for dual compliance testing
- **Device Audit Samples**: Audit scripts for Linux and Windows systems

## 🐛 Troubleshooting

### Common Issues
- **Port 5000 already in use**: Change the port in `app.py` or stop conflicting services
- **ModuleNotFoundError**: Ensure `pip install -r requirements.txt` was executed successfully
- **File upload failures**: Check file size (max 50MB) and format (CSV only)
- **Analysis errors**: Verify CSV file has proper headers and valid data

### Logs
- Application logs are stored in `server.log`
- Audit trail events are recorded in `compliance_audit.db`

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 📞 Contact

For support or inquiries:
- Email: nareshjain704@gmail.com
- Phone: +91 99xxx xxxx7
- Location: Mumbai, India

---

*© 2025-2026 DPDP Compliance Checker. All rights reserved.*