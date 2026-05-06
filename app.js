// Global variables
let currentFile = null;
let complianceReport = null;
let currentComplianceType = 'dpdp'; // Default to DPDP
let compliancePieChart = null;
let activityBarChart = null;
let currentUser = null;
let fetchedApiData = null;

// Initialize the application
document.addEventListener('DOMContentLoaded', function() {
    // Setup drag and drop functionality
    setupDragDrop();
    
    // Setup navigation
    setupNavigation();
    
    // Initialize animations
    initializeAnimations();
    
    // Setup compliance type selector
    setupComplianceTypeSelector();
    
    
    // Check authentication status
    checkAuthStatus();
    
    // Setup download dropdown interactions
    setupDownloadDropdown();
    
    // Close dropdown when clicking outside
    document.addEventListener('click', function(e) {
        if (!e.target.closest('.user-menu')) {
            document.getElementById('userDropdown')?.classList.remove('active');
        }
    });
});

function setupDownloadDropdown() {
    const dropdown = document.querySelector('.results-actions .dropdown');
    const button = document.getElementById('downloadDropdown');
    const menu = dropdown?.querySelector('.dropdown-menu');

    if (!dropdown || !button || !menu) {
        console.warn('Dropdown elements not found - dropdown setup skipped');
        return;
    }

    console.log('Setting up download dropdown');

    // Toggle dropdown on button click
    button.addEventListener('click', function(event) {
        console.log('Download button clicked');
        event.stopPropagation();
        dropdown.classList.toggle('show');
    });

    // Don't close dropdown when clicking inside menu items - let onclick handlers run
    menu.addEventListener('click', function(event) {
        event.stopPropagation();
    });

    // Close dropdown when clicking outside
    document.addEventListener('click', function(event) {
        if (!event.target.closest('.results-actions .dropdown')) {
            dropdown.classList.remove('show');
        }
    });
}

// Setup compliance type selector
function setupComplianceTypeSelector() {
    const radioButtons = document.querySelectorAll('input[name="complianceType"]');
    
    radioButtons.forEach(radio => {
        radio.addEventListener('change', function() {
            currentComplianceType = this.value;
            updateSampleDisplay();
        });
    });
    
    // Initialize display
    updateSampleDisplay();
}

// Update sample file display based on compliance type
function updateSampleDisplay() {
    const dpdpSamples = document.getElementById('dpdpSamples');
    const sebiSamples = document.getElementById('sebiSamples');
    const bothSamples = document.getElementById('bothSamples');
    const deviceSamples = document.getElementById('deviceSamples');
    const uploadHint = document.getElementById('uploadHint');
    const fileInput = document.getElementById('fileInput');
    
    if (currentComplianceType === 'dpdp') {
        dpdpSamples.style.display = 'block';
        sebiSamples.style.display = 'none';
        bothSamples.style.display = 'none';
        deviceSamples.style.display = 'none';
        uploadHint.textContent = 'CSV files only (max 50MB)';
        fileInput.accept = '.csv';
    } else if (currentComplianceType === 'sebi') {
        dpdpSamples.style.display = 'none';
        sebiSamples.style.display = 'block';
        bothSamples.style.display = 'none';
        deviceSamples.style.display = 'none';
        uploadHint.textContent = 'CSV files only (max 50MB)';
        fileInput.accept = '.csv';
    } else if (currentComplianceType === 'device') {
        dpdpSamples.style.display = 'none';
        sebiSamples.style.display = 'none';
        bothSamples.style.display = 'none';
        deviceSamples.style.display = 'block';
        uploadHint.textContent = 'JSON files only (from device audit scripts)';
        fileInput.accept = '.json';
    } else {
        dpdpSamples.style.display = 'none';
        sebiSamples.style.display = 'none';
        bothSamples.style.display = 'block';
        deviceSamples.style.display = 'none';
        uploadHint.textContent = 'CSV files only (max 50MB)';
        fileInput.accept = '.csv';
    }
}

// Setup drag and drop functionality
function setupDragDrop() {
    const uploadArea = document.getElementById('uploadArea');
    const fileInput = document.getElementById('fileInput');
    
    // Drag over
    uploadArea.addEventListener('dragover', function(e) {
        e.preventDefault();
        uploadArea.style.background = '#f1f5f9';
        uploadArea.style.borderColor = '#764ba2';
    });
    
    // Drag leave
    uploadArea.addEventListener('dragleave', function(e) {
        e.preventDefault();
        uploadArea.style.background = '#f8fafc';
        uploadArea.style.borderColor = '#667eea';
    });
    
    // Drop
    uploadArea.addEventListener('drop', function(e) {
        e.preventDefault();
        uploadArea.style.background = '#f8fafc';
        uploadArea.style.borderColor = '#667eea';
        
        const files = e.dataTransfer.files;
        if (files.length > 0 && files[0].type === 'text/csv' || files[0].name.endsWith('.csv')) {
            handleFileSelect({ target: { files: files } });
        } else {
            showError('Please upload a valid CSV file');
        }
    });
    
    // Click to upload
    uploadArea.addEventListener('click', function(e) {
        if (e.target.id !== 'fileInput') {
            fileInput.click();
        }
    });
}

// Handle file selection
function handleFileSelect(event) {
    // Check if user is logged in
    if (!currentUser) {
        openAuthModal('login');
        showError('Please login to perform compliance checks');
        event.target.value = ''; // Clear so they can re-upload after login
        return;
    }
    
    const files = event.target.files;
    
    // Store files locally before clearing the input value
    if (files.length > 0) {
        currentFile = files[0];
        
        // Clear the input so selecting the same file again triggers the change event
        event.target.value = '';
        
        // Validate file size
        if (currentFile.size > 50 * 1024 * 1024) {
            showError('File size exceeds 50MB limit');
            return;
        }
        
        // Validate file type based on compliance type
        if (currentComplianceType === 'device') {
            if (!currentFile.name.endsWith('.json')) {
                showError('Please upload a valid JSON file from device audit');
                return;
            }
        } else {
            if (!currentFile.name.endsWith('.csv')) {
                showError('Please upload a valid CSV file');
                return;
            }
        }
        
        // Show file information and upload
        uploadFile(currentFile);
    }
}

// Upload file to backend
function uploadFile(file) {
    // Determine API endpoint and loading message based on compliance type
    let endpoint = '/api/upload';
    let loadingMessage = 'Analyzing data for DPDP compliance...';
    
    if (currentComplianceType === 'sebi') {
        endpoint = '/api/upload/sebi';
        loadingMessage = 'Analyzing data for SEBI compliance...';
    } else if (currentComplianceType === 'both') {
        endpoint = '/api/upload/both';
        loadingMessage = 'Analyzing data for DPDP & SEBI compliance...';
    } else if (currentComplianceType === 'device') {
        endpoint = '/api/device/audit';
        loadingMessage = 'Analyzing device audit data...';
    }
    
    showLoading(true, loadingMessage);
    
    const formData = new FormData();
    formData.append('file', file);
    
    // Get API key if available
    const apiKey = getApiKey();
    const headers = {};
    if (apiKey) {
        headers['X-API-Key'] = apiKey;
    }
    
    fetch(endpoint, {
        method: 'POST',
        headers: headers,
        body: formData
    })
    .then(response => {
        if (!response.ok) {
            return response.text().then(text => { throw new Error(text || 'Server error'); });
        }
        return response.json();
    })
    .then(data => {
        showLoading(false);
        
        console.log('API response:', data);
        
        if (data.error) {
            showError(data.error);
            return;
        }
        
        // Handle both compliance types
        if (currentComplianceType === 'both' && data.dpdp && data.sebi) {
            console.log('Both compliance response:', data);
            displayBothResults(file.name, data);
        } else if (currentComplianceType === 'device') {
            console.log('Device audit data:', data);
            complianceReport = data;
            displayDeviceAuditResults(file.name);
        } else {
            console.log('Single compliance response:', data);
            complianceReport = data;
            displayResults(file.name);
        }
        
        // Refresh dashboard data after successful check
        refreshDashboard();
    })
    .catch(error => {
        showLoading(false);
        console.error('Upload error:', error);
        showError('Error uploading file: ' + error.message);
    });
}

// Display compliance results
function displayResults(fileName) {
    console.log('displayResults called with fileName:', fileName);
    console.log('complianceReport:', complianceReport);

    // Make sure the results SECTION itself is visible (SPA may have hidden it)
    const resultsSection = document.getElementById('results');
    if (resultsSection) resultsSection.style.display = 'block';

    const resultsContainer = document.getElementById('resultsContainer');
    const resultsFileName = document.getElementById('resultsFileName');

    resultsFileName.textContent = `File analyzed: ${fileName}`;
    resultsContainer.style.display = 'block';

    // Determine if SEBI or DPDP report
    const isSebiReport = complianceReport.compliance_type === 'SEBI';
    console.log('isSebiReport:', isSebiReport);
    
    // Display overall score
    const overallScore = document.getElementById('overallScore');
    const scoreFill = document.getElementById('scoreFill');
    const riskLevel = document.getElementById('riskLevel');
    
    overallScore.textContent = complianceReport.overall_score + '%';
    scoreFill.style.width = complianceReport.overall_score + '%';
    
    // Set risk level color
    riskLevel.textContent = `Risk Level: ${complianceReport.risk_level}`;
    setRiskLevelStyle(riskLevel, complianceReport.risk_level);
    
    // Display compliance type badge
    const complianceTypeBadge = document.getElementById('complianceTypeBadge');
    if (isSebiReport) {
        complianceTypeBadge.innerHTML = '<span class="badge sebi-badge"><i class="fas fa-building-columns"></i> SEBI Compliance</span>';
    } else {
        complianceTypeBadge.innerHTML = '<span class="badge dpdp-badge"><i class="fas fa-user-shield"></i> DPDP Compliance</span>';
    }
    
    // Show/hide appropriate sections
    if (isSebiReport) {
        displaySebiResults(complianceReport);
    } else {
        displayDpdpResults(complianceReport);
    }
    
    // Add animation and scroll to results
    resultsContainer.classList.add('success-animation');
    setTimeout(() => resultsContainer.scrollIntoView({ behavior: 'smooth' }), 50);
}

// Display DPDP-specific results
function displayDpdpResults(report) {
    // Hide SEBI sections, show DPDP sections
    document.getElementById('sebiCategoryScores').style.display = 'none';
    document.getElementById('dpdpBreakdown').style.display = 'grid';
    document.getElementById('sebiBreakdown').style.display = 'none';
    
    // Display risk assessment
    const riskAssessment = document.getElementById('riskAssessment');
    if (report.risk_assessment && report.risk_assessment.length > 0) {
        riskAssessment.innerHTML = report.risk_assessment.map(item => 
            `<div><i class="fas fa-exclamation-triangle"></i> ${item}</div>`
        ).join('');
    } else {
        riskAssessment.innerHTML = '<div>No high-risk issues detected</div>';
    }
    
    // Display personal data fields
    const personalDataFields = document.getElementById('personalDataFields');
    if (report.personal_data_fields && report.personal_data_fields.length > 0) {
        personalDataFields.innerHTML = report.personal_data_fields.map(field => 
            `<div><i class="fas fa-user"></i> ${field}</div>`
        ).join('');
    } else {
        personalDataFields.innerHTML = '<div>No personal data fields detected</div>';
    }
    
    // Display sensitive data fields
    const sensitiveDataFields = document.getElementById('sensitiveDataFields');
    if (report.sensitive_data_fields && report.sensitive_data_fields.length > 0) {
        sensitiveDataFields.innerHTML = report.sensitive_data_fields.map(field => 
            `<div><i class="fas fa-shield-alt"></i> ${field}</div>`
        ).join('');
    } else {
        sensitiveDataFields.innerHTML = '<div>No sensitive data fields detected</div>';
    }
    
    // Display compliance issues
    const complianceIssues = document.getElementById('complianceIssues');
    if (report.compliance_issues && report.compliance_issues.length > 0) {
        complianceIssues.innerHTML = report.compliance_issues.map(issue => 
            `<div><i class="fas fa-times-circle"></i> ${issue}</div>`
        ).join('');
        complianceIssues.style.background = '';
        complianceIssues.style.borderLeftColor = '';
        complianceIssues.style.color = '';
    } else {
        complianceIssues.innerHTML = '<div>No compliance issues detected</div>';
        complianceIssues.style.background = '#f0fdf4';
        complianceIssues.style.borderLeftColor = '#22c55e';
        complianceIssues.style.color = '#166534';
    }
    
    // Display recommendations
    const recommendations = document.getElementById('recommendations');
    if (report.recommendations && report.recommendations.length > 0) {
        recommendations.innerHTML = report.recommendations.map(recommendation => 
            `<div><i class="fas fa-check-circle"></i> ${recommendation}</div>`
        ).join('');
    }
    
    // Display data statistics
    document.getElementById('totalRecords').textContent = report.total_records;
    document.getElementById('totalColumns').textContent = report.total_columns;
    document.getElementById('personalDataCount').textContent = report.personal_data_fields ? report.personal_data_fields.length : 0;
    document.getElementById('sensitiveDataCount').textContent = report.sensitive_data_fields ? report.sensitive_data_fields.length : 0;
    
    // Display compliance breakdown
    const anonymizationStatus = document.getElementById('anonymizationStatus');
    anonymizationStatus.textContent = report.anonymization_status || 'Unknown';
    setStatusStyle(anonymizationStatus, report.anonymization_status);
    
    const consentMechanism = document.getElementById('consentMechanism');
    consentMechanism.textContent = report.consent_mechanism || 'Unknown';
    setStatusStyle(consentMechanism, report.consent_mechanism);
    
    const dataRetention = document.getElementById('dataRetention');
    dataRetention.textContent = report.data_retention || 'Unknown';
    setStatusStyle(dataRetention, report.data_retention);
    
    const securityMeasures = document.getElementById('securityMeasures');
    securityMeasures.textContent = report.security_measures || 'Unknown';
    setStatusStyle(securityMeasures, report.security_measures);
    
    const incidentResponse = document.getElementById('incidentResponse');
    incidentResponse.textContent = report.incident_response || 'Unknown';
    setStatusStyle(incidentResponse, report.incident_response);
    
    const dataProtectionOfficer = document.getElementById('dataProtectionOfficer');
    dataProtectionOfficer.textContent = report.data_protection_officer || 'Unknown';
    setStatusStyle(dataProtectionOfficer, report.data_protection_officer);
    
    // Display detailed report
    displayDetailedReport(report, false);
}

// Display SEBI-specific results
function displaySebiResults(report) {
    console.log('displaySebiResults called with report:', report);
    // Show SEBI sections, hide DPDP sections
    document.getElementById('sebiCategoryScores').style.display = 'block';
    document.getElementById('dpdpBreakdown').style.display = 'none';
    document.getElementById('sebiBreakdown').style.display = 'grid';
    
    // Display category scores
    const categoryScores = report.category_scores || {};
    
    document.getElementById('eligibilityScore').textContent = (categoryScores.eligibility_requirements || 0) + '%';
    document.getElementById('financialScore').textContent = (categoryScores.financial_disclosures || 0) + '%';
    document.getElementById('capitalScore').textContent = (categoryScores.capital_structure || 0) + '%';
    document.getElementById('boardScore').textContent = (categoryScores.board_composition || 0) + '%';
    document.getElementById('committeesScore').textContent = (categoryScores.board_committees || 0) + '%';
    document.getElementById('disclosureScore').textContent = (categoryScores.disclosure_requirements || 0) + '%';
    document.getElementById('auditScore').textContent = (categoryScores.audit_requirements || 0) + '%';
    document.getElementById('legalScore').textContent = (categoryScores.legal_requirements || 0) + '%';
    
    // Color code category scores
    colorCodeScore('eligibilityScore', categoryScores.eligibility_requirements);
    colorCodeScore('financialScore', categoryScores.financial_disclosures);
    colorCodeScore('capitalScore', categoryScores.capital_structure);
    colorCodeScore('boardScore', categoryScores.board_composition);
    colorCodeScore('committeesScore', categoryScores.board_committees);
    colorCodeScore('disclosureScore', categoryScores.disclosure_requirements);
    colorCodeScore('auditScore', categoryScores.audit_requirements);
    colorCodeScore('legalScore', categoryScores.legal_requirements);
    
    // Display risk assessment
    const riskAssessment = document.getElementById('riskAssessment');
    if (report.risk_assessment && report.risk_assessment.length > 0) {
        riskAssessment.innerHTML = report.risk_assessment.map(item => 
            `<div><i class="fas fa-exclamation-triangle"></i> ${item}</div>`
        ).join('');
    } else {
        riskAssessment.innerHTML = '<div>No high-risk issues detected</div>';
    }
    
    // Display financial data fields
    const personalDataFields = document.getElementById('personalDataFields');
    if (report.financial_data_fields && report.financial_data_fields.length > 0) {
        personalDataFields.innerHTML = report.financial_data_fields.map(field => 
            `<div><i class="fas fa-coins"></i> ${field}</div>`
        ).join('');
    } else {
        personalDataFields.innerHTML = '<div>No financial data fields detected</div>';
    }
    
    // Display governance data fields
    const sensitiveDataFields = document.getElementById('sensitiveDataFields');
    if (report.governance_data_fields && report.governance_data_fields.length > 0) {
        sensitiveDataFields.innerHTML = report.governance_data_fields.map(field => 
            `<div><i class="fas fa-users-cog"></i> ${field}</div>`
        ).join('');
    } else {
        sensitiveDataFields.innerHTML = '<div>No governance data fields detected</div>';
    }
    
    // Display compliance issues
    const complianceIssues = document.getElementById('complianceIssues');
    if (report.compliance_issues && report.compliance_issues.length > 0) {
        complianceIssues.innerHTML = report.compliance_issues.map(issue => 
            `<div><i class="fas fa-times-circle"></i> ${issue}</div>`
        ).join('');
        complianceIssues.style.background = '';
        complianceIssues.style.borderLeftColor = '';
        complianceIssues.style.color = '';
    } else {
        complianceIssues.innerHTML = '<div>No compliance issues detected</div>';
        complianceIssues.style.background = '#f0fdf4';
        complianceIssues.style.borderLeftColor = '#22c55e';
        complianceIssues.style.color = '#166534';
    }
    
    // Display recommendations
    const recommendations = document.getElementById('recommendations');
    if (report.detailed_recommendations && report.detailed_recommendations.length > 0) {
        recommendations.innerHTML = report.detailed_recommendations.map(recommendation => 
            `<div><i class="fas fa-check-circle"></i> ${recommendation}</div>`
        ).join('');
    }
    
    // Display data statistics
    document.getElementById('totalRecords').textContent = report.total_records;
    document.getElementById('totalColumns').textContent = report.total_columns;
    document.getElementById('personalDataCount').textContent = report.financial_data_fields ? report.financial_data_fields.length : 0;
    document.getElementById('sensitiveDataCount').textContent = report.governance_data_fields ? report.governance_data_fields.length : 0;
    
    // Display SEBI compliance breakdown
    const ipoReadiness = document.getElementById('ipoReadiness');
    ipoReadiness.textContent = report.ipo_readiness || 'Unknown';
    setStatusStyle(ipoReadiness, report.ipo_readiness);
    
    const boardCompliance = document.getElementById('boardCompliance');
    boardCompliance.textContent = report.board_compliance || 'Unknown';
    setStatusStyle(boardCompliance, report.board_compliance);
    
    const independentDirectorsStatus = document.getElementById('independentDirectorsStatus');
    independentDirectorsStatus.textContent = report.independent_directors_status || 'Unknown';
    setStatusStyle(independentDirectorsStatus, report.independent_directors_status);
    
    const womenDirectorStatus = document.getElementById('womenDirectorStatus');
    womenDirectorStatus.textContent = report.women_director_status || 'Unknown';
    setStatusStyle(womenDirectorStatus, report.women_director_status);
    
    const auditCommitteeStatus = document.getElementById('auditCommitteeStatus');
    auditCommitteeStatus.textContent = report.audit_committee_status || 'Unknown';
    setStatusStyle(auditCommitteeStatus, report.audit_committee_status);
    
    const statutoryAuditStatus = document.getElementById('statutoryAuditStatus');
    statutoryAuditStatus.textContent = report.statutory_audit_status || 'Unknown';
    setStatusStyle(statutoryAuditStatus, report.statutory_audit_status);
    
    const promoterContributionStatus = document.getElementById('promoterContributionStatus');
    promoterContributionStatus.textContent = report.promoter_contribution_status || 'Unknown';
    setStatusStyle(promoterContributionStatus, report.promoter_contribution_status);
    
    const publicShareholdingStatus = document.getElementById('publicShareholdingStatus');
    publicShareholdingStatus.textContent = report.public_shareholding_status || 'Unknown';
    setStatusStyle(publicShareholdingStatus, report.public_shareholding_status);
    
    // Display detailed report
    displayDetailedReport(report, true);
}

// Color code score values
function colorCodeScore(elementId, score) {
    const element = document.getElementById(elementId);
    if (!element) return;
    
    if (score >= 80) {
        element.style.color = '#22c55e';
    } else if (score >= 60) {
        element.style.color = '#ffc107';
    } else if (score >= 40) {
        element.style.color = '#f97316';
    } else {
        element.style.color = '#ef4444';
    }
}

// Set status style
function setStatusStyle(element, status) {
    if (!element || !status) return;
    element.className = 'status-value';
    const statusLower = status.toLowerCase();
    if (statusLower === 'implemented' || statusLower === 'compliant') {
        element.style.color = '#22c55e';
        element.style.fontWeight = 'bold';
    } else if (statusLower === 'partial') {
        element.style.color = '#ffc107';
        element.style.fontWeight = 'bold';
    } else if (['requires improvement', 'not implemented', 'non-compliant', 'missing', 'incomplete', 'data missing', 'unknown'].includes(statusLower)) {
        element.style.color = '#ef4444';
        element.style.fontWeight = 'bold';
    } else {
        element.style.color = '#666';
    }
}

// Get status HTML
function getStatusHtml(label, status) {
    if (!status) return `<div><strong>${label}:</strong> <span>Unknown</span></div>`;
    let style = '';
    const statusLower = status.toLowerCase();
    if (statusLower === 'implemented' || statusLower === 'compliant') {
        style = 'color: #22c55e; font-weight: bold;';
    } else if (statusLower === 'partial') {
        style = 'color: #ffc107; font-weight: bold;';
    } else if (['requires improvement', 'not implemented', 'non-compliant', 'missing', 'incomplete'].includes(statusLower)) {
        style = 'color: #ef4444; font-weight: bold;';
    }
    return `<div><strong>${label}:</strong> <span style="${style}">${status}</span></div>`;
}

// Display detailed report
function displayDetailedReport(report, isSebiReport) {
    const detailedReport = document.getElementById('detailedReport');
    const reportContent = [];
    
    if (isSebiReport) {
        // SEBI detailed report
        if (report.company_info && Object.keys(report.company_info).length > 0) {
            reportContent.push(`<div><strong>Company Information:</strong></div>`);
            Object.entries(report.company_info).forEach(([key, value]) => {
                reportContent.push(`<div style="padding-left: 20px;">${key}: ${value}</div>`);
            });
        }
        
        if (report.eligibility_status && Object.keys(report.eligibility_status).length > 0) {
            reportContent.push(`<div><strong>Eligibility Status:</strong></div>`);
            Object.entries(report.eligibility_status).forEach(([key, value]) => {
                reportContent.push(getStatusHtml(key, value));
            });
        }
        
        if (report.capital_structure && Object.keys(report.capital_structure).length > 0) {
            reportContent.push(`<div><strong>Capital Structure:</strong></div>`);
            Object.entries(report.capital_structure).forEach(([key, value]) => {
                reportContent.push(getStatusHtml(key, value));
            });
        }
    } else {
        // DPDP detailed report
        reportContent.push(getStatusHtml('Cross-border Transfer', report.cross_border_transfer));
        reportContent.push(getStatusHtml('Audit Trails', report.audit_trails));
    }
    
    // Add data types information
    if (report.data_types && Object.keys(report.data_types).length > 0) {
        reportContent.push(`<div><strong>Data Types:</strong></div>`);
        Object.entries(report.data_types).forEach(([field, type]) => {
            reportContent.push(`<div style="padding-left: 20px;">${field}: ${type}</div>`);
        });
    }
    
    detailedReport.innerHTML = reportContent.join('');
}

// Display both DPDP and SEBI results
function displayBothResults(fileName, data) {
    // Make sure the results section is visible
    const resultsSection = document.getElementById('results');
    if (resultsSection) resultsSection.style.display = 'block';

    const resultsContainer = document.getElementById('resultsContainer');
    const resultsFileName = document.getElementById('resultsFileName');
    
    resultsFileName.textContent = `File analyzed: ${fileName} (DPDP + SEBI Compliance)`;
    resultsContainer.style.display = 'block';
    
    // Calculate combined score
    const dpdpScore = data.dpdp.overall_score || 0;
    const sebiScore = data.sebi.overall_score || 0;
    const combinedScore = Math.round((dpdpScore + sebiScore) / 2);
    
    // Display combined score
    const overallScore = document.getElementById('overallScore');
    const scoreFill = document.getElementById('scoreFill');
    const riskLevel = document.getElementById('riskLevel');
    
    overallScore.textContent = combinedScore + '%';
    scoreFill.style.width = combinedScore + '%';
    
    // Determine combined risk level
    let combinedRisk = 'Low';
    if (combinedScore < 40) combinedRisk = 'Critical';
    else if (combinedScore < 60) combinedRisk = 'High';
    else if (combinedScore < 80) combinedRisk = 'Medium';
    
    riskLevel.textContent = `Risk Level: ${combinedRisk}`;
    setRiskLevelStyle(riskLevel, combinedRisk);
    
    // Display both badges
    const complianceTypeBadge = document.getElementById('complianceTypeBadge');
    complianceTypeBadge.innerHTML = `
        <span class="badge dpdp-badge"><i class="fas fa-user-shield"></i> DPDP: ${dpdpScore}%</span>
        <span class="badge sebi-badge"><i class="fas fa-building-columns"></i> SEBI: ${sebiScore}%</span>
    `;
    
    // Show both category scores
    document.getElementById('sebiCategoryScores').style.display = 'block';
    document.getElementById('dpdpBreakdown').style.display = 'grid';
    document.getElementById('sebiBreakdown').style.display = 'grid';
    
    // Display SEBI category scores
    const categoryScores = data.sebi.category_scores || {};
    document.getElementById('eligibilityScore').textContent = (categoryScores.eligibility_requirements || 0) + '%';
    document.getElementById('financialScore').textContent = (categoryScores.financial_disclosures || 0) + '%';
    document.getElementById('capitalScore').textContent = (categoryScores.capital_structure || 0) + '%';
    document.getElementById('boardScore').textContent = (categoryScores.board_composition || 0) + '%';
    document.getElementById('committeesScore').textContent = (categoryScores.board_committees || 0) + '%';
    document.getElementById('disclosureScore').textContent = (categoryScores.disclosure_requirements || 0) + '%';
    document.getElementById('auditScore').textContent = (categoryScores.audit_requirements || 0) + '%';
    document.getElementById('legalScore').textContent = (categoryScores.legal_requirements || 0) + '%';
    
    // Color code scores
    colorCodeScore('eligibilityScore', categoryScores.eligibility_requirements);
    colorCodeScore('financialScore', categoryScores.financial_disclosures);
    colorCodeScore('capitalScore', categoryScores.capital_structure);
    colorCodeScore('boardScore', categoryScores.board_composition);
    colorCodeScore('committeesScore', categoryScores.board_committees);
    colorCodeScore('disclosureScore', categoryScores.disclosure_requirements);
    colorCodeScore('auditScore', categoryScores.audit_requirements);
    colorCodeScore('legalScore', categoryScores.legal_requirements);
    
    // Combine issues and recommendations
    const combinedIssues = [...(data.dpdp.compliance_issues || []), ...(data.sebi.compliance_issues || [])];
    const combinedRecommendations = [...(data.dpdp.detailed_recommendations || data.dpdp.recommendations || []), ...(data.sebi.detailed_recommendations || [])];
    
    // Display combined compliance issues
    const complianceIssues = document.getElementById('complianceIssues');
    if (combinedIssues.length > 0) {
        complianceIssues.innerHTML = combinedIssues.map(issue => 
            `<div><i class="fas fa-times-circle"></i> ${issue}</div>`
        ).join('');
    } else {
        complianceIssues.innerHTML = '<div>No compliance issues detected</div>';
    }
    
    // Display combined recommendations
    const recommendations = document.getElementById('recommendations');
    if (combinedRecommendations.length > 0) {
        recommendations.innerHTML = combinedRecommendations.map(recommendation => 
            `<div><i class="fas fa-check-circle"></i> ${recommendation}</div>`
        ).join('');
    }
    
    // Display data statistics
    document.getElementById('totalRecords').textContent = data.dpdp.total_records || data.sebi.total_records || 0;
    document.getElementById('totalColumns').textContent = data.dpdp.total_columns || data.sebi.total_columns || 0;
    document.getElementById('personalDataCount').textContent = (data.dpdp.personal_data_fields?.length || 0) + (data.sebi.financial_data_fields?.length || 0);
    document.getElementById('sensitiveDataCount').textContent = (data.dpdp.sensitive_data_fields?.length || 0) + (data.sebi.governance_data_fields?.length || 0);
    
    // Display DPDP breakdown
    const anonymizationStatus = document.getElementById('anonymizationStatus');
    anonymizationStatus.textContent = data.dpdp.anonymization_status || 'Unknown';
    setStatusStyle(anonymizationStatus, data.dpdp.anonymization_status);
    
    const consentMechanism = document.getElementById('consentMechanism');
    consentMechanism.textContent = data.dpdp.consent_mechanism || 'Unknown';
    setStatusStyle(consentMechanism, data.dpdp.consent_mechanism);
    
    const dataRetention = document.getElementById('dataRetention');
    dataRetention.textContent = data.dpdp.data_retention || 'Unknown';
    setStatusStyle(dataRetention, data.dpdp.data_retention);
    
    const securityMeasures = document.getElementById('securityMeasures');
    securityMeasures.textContent = data.dpdp.security_measures || 'Unknown';
    setStatusStyle(securityMeasures, data.dpdp.security_measures);
    
    const incidentResponse = document.getElementById('incidentResponse');
    incidentResponse.textContent = data.dpdp.incident_response || 'Unknown';
    setStatusStyle(incidentResponse, data.dpdp.incident_response);
    
    const dataProtectionOfficer = document.getElementById('dataProtectionOfficer');
    dataProtectionOfficer.textContent = data.dpdp.data_protection_officer || 'Unknown';
    setStatusStyle(dataProtectionOfficer, data.dpdp.data_protection_officer);
    
    // Display SEBI breakdown
    const ipoReadiness = document.getElementById('ipoReadiness');
    ipoReadiness.textContent = data.sebi.ipo_readiness || 'Unknown';
    setStatusStyle(ipoReadiness, data.sebi.ipo_readiness);
    
    const boardCompliance = document.getElementById('boardCompliance');
    boardCompliance.textContent = data.sebi.board_compliance || 'Unknown';
    setStatusStyle(boardCompliance, data.sebi.board_compliance);
    
    const independentDirectorsStatus = document.getElementById('independentDirectorsStatus');
    independentDirectorsStatus.textContent = data.sebi.independent_directors_status || 'Unknown';
    setStatusStyle(independentDirectorsStatus, data.sebi.independent_directors_status);
    
    const womenDirectorStatus = document.getElementById('womenDirectorStatus');
    womenDirectorStatus.textContent = data.sebi.women_director_status || 'Unknown';
    setStatusStyle(womenDirectorStatus, data.sebi.women_director_status);
    
    const auditCommitteeStatus = document.getElementById('auditCommitteeStatus');
    auditCommitteeStatus.textContent = data.sebi.audit_committee_status || 'Unknown';
    setStatusStyle(auditCommitteeStatus, data.sebi.audit_committee_status);
    
    const statutoryAuditStatus = document.getElementById('statutoryAuditStatus');
    statutoryAuditStatus.textContent = data.sebi.statutory_audit_status || 'Unknown';
    setStatusStyle(statutoryAuditStatus, data.sebi.statutory_audit_status);
    
    const promoterContributionStatus = document.getElementById('promoterContributionStatus');
    promoterContributionStatus.textContent = data.sebi.promoter_contribution_status || 'Unknown';
    setStatusStyle(promoterContributionStatus, data.sebi.promoter_contribution_status);
    
    const publicShareholdingStatus = document.getElementById('publicShareholdingStatus');
    publicShareholdingStatus.textContent = data.sebi.public_shareholding_status || 'Unknown';
    setStatusStyle(publicShareholdingStatus, data.sebi.public_shareholding_status);
    
    // Display detailed report
    const detailedReport = document.getElementById('detailedReport');
    let reportContent = [];
    
    reportContent.push('<div style="margin-bottom: 15px;"><strong>DPDP Compliance Details:</strong></div>');
    reportContent.push(getStatusHtml('Cross-border Transfer', data.dpdp.cross_border_transfer));
    reportContent.push(getStatusHtml('Audit Trails', data.dpdp.audit_trails));
    
    reportContent.push('<div style="margin: 15px 0;"><strong>SEBI Compliance Details:</strong></div>');
    if (data.sebi.company_info) {
        Object.entries(data.sebi.company_info).forEach(([key, value]) => {
            reportContent.push(`<div style="padding-left: 20px;">${key}: ${value}</div>`);
        });
    }
    
    detailedReport.innerHTML = reportContent.join('');
    
    // Store for download
    complianceReport = { dpdp: data.dpdp, sebi: data.sebi, combined: true };
    
    resultsContainer.classList.add('success-animation');
}

// Display Device Audit Results
function displayDeviceAuditResults(fileName) {
    console.log('Device audit data:', complianceReport);
    console.log('Overall score:', complianceReport.overall_score);
    console.log('Compliance status:', complianceReport.compliance_status);
    
    // Make sure the results section is visible
    const resultsSection = document.getElementById('results');
    if (resultsSection) resultsSection.style.display = 'block';

    const resultsContainer = document.getElementById('resultsContainer');
    const resultsFileName = document.getElementById('resultsFileName');
    
    resultsFileName.textContent = `Device Audit analyzed: ${fileName}`;
    resultsContainer.style.display = 'block';
    setTimeout(() => resultsContainer.scrollIntoView({ behavior: 'smooth' }), 50);
    
    const overallScore = document.getElementById('overallScore');
    const scoreFill = document.getElementById('scoreFill');
    const riskLevel = document.getElementById('riskLevel');
    
    console.log('Setting score to:', complianceReport.overall_score + '%');
    overallScore.textContent = (complianceReport.overall_score || 0) + '%';
    scoreFill.style.width = (complianceReport.overall_score || 0) + '%';
    
    riskLevel.textContent = `Risk Level: ${complianceReport.risk_level || 'Unknown'}`;
    setRiskLevelStyle(riskLevel, complianceReport.risk_level || 'Unknown');
    
    const complianceTypeBadge = document.getElementById('complianceTypeBadge');
    complianceTypeBadge.innerHTML = '<span style="background: #667eea; color: white; padding: 5px 15px; border-radius: 20px; font-size: 14px;"><i class="fas fa-laptop"></i> Device Audit Compliance</span>';
    
    // Hide SEBI sections, show DPDP sections
    document.getElementById('sebiCategoryScores').style.display = 'none';
    document.getElementById('dpdpBreakdown').style.display = 'grid';
    document.getElementById('sebiBreakdown').style.display = 'none';
    
    // Display audit metadata
    const auditMeta = complianceReport.audit_metadata || {};
    const riskAssessment = document.getElementById('riskAssessment');
    riskAssessment.innerHTML = `
        <div><i class="fas fa-desktop"></i> Hostname: ${auditMeta.hostname || 'Unknown'}</div>
        <div><i class="fas fa-info-circle"></i> OS: ${auditMeta.os || 'Unknown'}</div>
        <div><i class="fas fa-calendar"></i> Audit Date: ${auditMeta.audit_date || 'Unknown'}</div>
    `;
    
    // Display check statistics
    const personalDataFields = document.getElementById('personalDataFields');
    personalDataFields.innerHTML = `
        <div><i class="fas fa-check-circle"></i> Passed: ${complianceReport.passed_checks || 0}</div>
        <div><i class="fas fa-times-circle"></i> Failed: ${complianceReport.failed_checks || 0}</div>
        <div><i class="fas fa-exclamation-circle"></i> Partial: ${complianceReport.partial_checks || 0}</div>
    `;
    
    const sensitiveDataFields = document.getElementById('sensitiveDataFields');
    const statusMap = complianceReport.compliance_status || {};
    let statusHtml = '';
    for (const [category, checks] of Object.entries(statusMap)) {
        if (category.startsWith('_')) continue;
        statusHtml += `<div style="margin-top: 8px; font-weight: bold; color: #667eea;">${category.replace('_', ' ').toUpperCase()}</div>`;
        for (const [check, result] of Object.entries(checks)) {
            if (check.startsWith('_')) continue;
            const statusIcon = result.status === 'Compliant' ? 'fa-check' : (result.status === 'Partial' ? 'fa-exclamation' : 'fa-times');
            const statusColor = result.status === 'Compliant' ? '#22c55e' : (result.status === 'Partial' ? '#ffc107' : '#ef4444');
            statusHtml += `<div style="padding-left: 15px;"><i class="fas ${statusIcon}" style="color: ${statusColor};"></i> ${check}: ${result.status}</div>`;
        }
    }
    sensitiveDataFields.innerHTML = statusHtml || '<div>No checks performed</div>';
    
    // Display compliance issues
    const complianceIssues = document.getElementById('complianceIssues');
    if (complianceReport.compliance_issues && complianceReport.compliance_issues.length > 0) {
        complianceIssues.innerHTML = complianceReport.compliance_issues.map(issue => 
            `<div><i class="fas fa-exclamation-triangle"></i> ${issue}</div>`
        ).join('');
        complianceIssues.style.background = '#fef3c7';
        complianceIssues.style.borderLeftColor = '#f59e0b';
        complianceIssues.style.color = '#92400e';
    } else {
        complianceIssues.innerHTML = '<div><i class="fas fa-check-circle"></i> No compliance issues detected</div>';
        complianceIssues.style.background = '#f0fdf4';
        complianceIssues.style.borderLeftColor = '#22c55e';
        complianceIssues.style.color = '#166534';
    }
    
    // Display recommendations
    const recommendations = document.getElementById('recommendations');
    if (complianceReport.recommendations && complianceReport.recommendations.length > 0) {
        recommendations.innerHTML = complianceReport.recommendations.map(rec => 
            `<div><i class="fas fa-lightbulb"></i> ${rec}</div>`
        ).join('');
    }
    
    // Display data statistics
    document.getElementById('totalRecords').textContent = complianceReport.total_checks || 0;
    document.getElementById('totalColumns').textContent = complianceReport.passed_checks || 0;
    document.getElementById('personalDataCount').textContent = complianceReport.failed_checks || 0;
    document.getElementById('sensitiveDataCount').textContent = complianceReport.partial_checks || 0;
    
    // Display DPDP breakdown - mapped to device audit
    const anonymizationStatus = document.getElementById('anonymizationStatus');
    const encryptionStatus = statusMap.encryption_status || {};
    anonymizationStatus.textContent = Object.values(encryptionStatus).some(s => s.status === 'Compliant') ? 'Compliant' : 'Needs Review';
    setStatusStyle(anonymizationStatus, anonymizationStatus.textContent);
    
    const consentMechanism = document.getElementById('consentMechanism');
    const accessStatus = statusMap.access_controls || {};
    consentMechanism.textContent = Object.values(accessStatus).every(s => s.status === 'Compliant') ? 'Implemented' : 'Needs Improvement';
    setStatusStyle(consentMechanism, consentMechanism.textContent);
    
    const dataRetention = document.getElementById('dataRetention');
    const dataProtection = statusMap.data_protection || {};
    dataRetention.textContent = Object.values(dataProtection).some(s => s.status === 'Compliant') ? 'Configured' : 'Not Configured';
    setStatusStyle(dataRetention, dataRetention.textContent);
    
    const securityMeasures = document.getElementById('securityMeasures');
    const softwareSecurity = statusMap.software_security || {};
    securityMeasures.textContent = Object.values(softwareSecurity).every(s => s.status === 'Compliant') ? 'Implemented' : 'Needs Review';
    setStatusStyle(securityMeasures, securityMeasures.textContent);
    
    const incidentResponse = document.getElementById('incidentResponse');
    const incidentResp = statusMap.incident_response || {};
    incidentResponse.textContent = Object.values(incidentResp).some(s => s.status === 'Compliant') ? 'Ready' : 'Not Ready';
    setStatusStyle(incidentResponse, incidentResponse.textContent);
    
    const dataProtectionOfficer = document.getElementById('dataProtectionOfficer');
    dataProtectionOfficer.textContent = 'User Device Check';
    dataProtectionOfficer.style.color = '#667eea';
    
    // Display detailed report
    const detailedReport = document.getElementById('detailedReport');
    let reportContent = [];
    
    reportContent.push('<div style="margin-bottom: 15px;"><strong>DPDP Rules Compliance Mapping:</strong></div>');
    for (const [rule, status] of Object.entries(complianceReport.dpdp_rules_mapped || {})) {
        const ruleStatusColor = status.status === 'Compliant' ? '#22c55e' : (status.status === 'Partial' ? '#ffc107' : '#ef4444');
        reportContent.push(`<div style="padding-left: 20px; color: ${ruleStatusColor};">• ${rule}: ${status.status}</div>`);
    }
    
    detailedReport.innerHTML = reportContent.join('');
    
    resultsContainer.classList.add('success-animation');
}

// Set risk level styling
function setRiskLevelStyle(element, level) {
    element.className = 'risk-level';
    switch(level.toLowerCase()) {
        case 'low':
            element.style.color = '#22c55e';
            break;
        case 'medium':
            element.style.color = '#ffc107';
            break;
        case 'high':
            element.style.color = '#f97316';
            break;
        case 'critical':
            element.style.color = '#ef4444';
            break;
        default:
            element.style.color = '#666';
    }
}

// Show loading indicator
function showLoading(show, customMessage) {
    const uploadContainer = document.querySelector('.upload-container');
    const loadingDiv = document.getElementById('loadingIndicator');
    
    if (show) {
        if (!loadingDiv) {
            let loadingMessage = customMessage || 'Analyzing data for DPDP compliance...';
            if (currentComplianceType === 'sebi' && !customMessage) {
                loadingMessage = 'Analyzing data for SEBI compliance...';
            } else if (currentComplianceType === 'both' && !customMessage) {
                loadingMessage = 'Analyzing data for DPDP & SEBI compliance...';
            } else if (currentComplianceType === 'device' && !customMessage) {
                loadingMessage = 'Analyzing device audit data...';
            }
            
            const loading = document.createElement('div');
            loading.id = 'loadingIndicator';
            loading.className = 'loading-container';
            loading.innerHTML = `
                <div class="loading-spinner">
                    <div class="spinner"></div>
                    <p>${loadingMessage}</p>
                </div>
            `;
            uploadContainer.appendChild(loading);
        }
    } else {
        if (loadingDiv) {
            loadingDiv.remove();
        }
    }
}

// Show error message
function showError(message) {
    const errorDiv = document.createElement('div');
    errorDiv.className = 'error-message';
    errorDiv.innerHTML = `
        <div class="error-content">
            <i class="fas fa-exclamation-circle"></i>
            <span>${message}</span>
        </div>
    `;
    
    // Try to show in auth modal first (for login/register errors)
    const authModal = document.getElementById('authModal');
    const loginForm = document.getElementById('loginForm');
    const registerForm = document.getElementById('registerForm');
    
    if (authModal && (loginForm?.style.display !== 'none' || registerForm?.style.display !== 'none')) {
        const authContainer = authModal.querySelector('.auth-container');
        if (authContainer) {
            authContainer.insertBefore(errorDiv, authContainer.firstChild);
        } else {
            authModal.insertBefore(errorDiv, authModal.querySelector('.modal-content').firstChild);
        }
    } else {
        // Show in upload container
        const container = document.querySelector('.upload-container');
        const uploadArea = document.getElementById('uploadArea');
        if (container && uploadArea) {
            container.insertBefore(errorDiv, uploadArea.nextSibling);
        } else {
            document.body.insertBefore(errorDiv, document.body.firstChild);
        }
    }
    
    // Remove error after 5 seconds
    setTimeout(() => {
        if (errorDiv.parentNode) {
            errorDiv.remove();
        }
    }, 5000);
}

// Download compliance report as PDF
function downloadPDFReport() {
    console.log('downloadPDFReport() called');
    if (!complianceReport) {
        console.error('No compliance report available');
        showError('No report available to download');
        return;
    }
    
    console.log('Current compliance type:', currentComplianceType);
    console.log('Compliance report:', complianceReport);
    
    const complianceType = currentComplianceType || 'dpdp';
    
    let endpoint, requestData;
    
    if (complianceType === 'both') {
        // For both compliance, use the combined download endpoint
        endpoint = '/api/report/both';
        requestData = {
            report_type: 'pdf',
            compliance_type: 'both',
            report_data: complianceReport  // This contains {dpdp: ..., sebi: ...}
        };
    } else {
        // For single compliance types, use the specific endpoints
        endpoint = complianceType === 'sebi' ? '/api/report/pdf/sebi' : '/api/report/pdf/dpdp';
        if (complianceReport && complianceReport.combined) {
            requestData = complianceType === 'sebi' ? complianceReport.sebi : complianceReport.dpdp;
        } else {
            requestData = complianceReport;
        }
    }
    
    console.log('Calling endpoint:', endpoint);
    console.log('Request data:', requestData);
    
    fetch(endpoint, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify(requestData)
    })
    .then(response => {
        console.log('Response status:', response.status);
        if (!response.ok) {
            throw new Error('Failed to generate PDF report');
        }
        return response.blob();
    })
    .then(blob => {
        console.log('Blob received, size:', blob.size);
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        
        // Generate filename based on compliance type
        let filename;
        if (complianceType === 'both') {
            filename = 'dpdp_sebi_compliance_report.pdf';
        } else if (complianceType === 'dpdp') {
            filename = 'dpdp_compliance_report.pdf';
        } else if (complianceType === 'sebi') {
            filename = 'sebi_compliance_report.pdf';
        } else {
            filename = 'compliance_report.pdf';
        }
        
        console.log('Downloading file:', filename);
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.URL.revokeObjectURL(url);
        console.log('Download triggered');
    })
    .catch(error => {
        console.error('Error downloading PDF:', error);
        showError('Failed to download PDF report');
    });
}

// Download compliance report as Excel
function downloadExcelReport() {
    console.log('downloadExcelReport() called');
    if (!complianceReport) {
        console.error('No compliance report available');
        showError('No report available to download');
        return;
    }
    
    console.log('Current compliance type:', currentComplianceType);
    console.log('Compliance report:', complianceReport);
    
    const complianceType = currentComplianceType || 'dpdp';
    
    let endpoint, requestData;
    
    if (complianceType === 'both') {
        // For both compliance, use the combined download endpoint
        endpoint = '/api/report/both';
        requestData = {
            report_type: 'excel',
            compliance_type: 'both',
            report_data: complianceReport  // This contains {dpdp: ..., sebi: ...}
        };
    } else {
        // For single compliance types, use the specific endpoints
        endpoint = complianceType === 'sebi' ? '/api/report/excel/sebi' : '/api/report/excel/dpdp';
        if (complianceReport && complianceReport.combined) {
            requestData = complianceType === 'sebi' ? complianceReport.sebi : complianceReport.dpdp;
        } else {
            requestData = complianceReport;
        }
    }
    
    console.log('Calling endpoint:', endpoint);
    console.log('Request data:', requestData);
    
    fetch(endpoint, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify(requestData)
    })
    .then(response => {
        console.log('Response status:', response.status);
        if (!response.ok) {
            throw new Error('Failed to generate Excel report');
        }
        return response.blob();
    })
    .then(blob => {
        console.log('Blob received, size:', blob.size);
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        
        // Generate filename based on compliance type
        let filename;
        if (complianceType === 'both') {
            filename = 'dpdp_sebi_compliance_report.xlsx';
        } else if (complianceType === 'dpdp') {
            filename = 'dpdp_compliance_report.xlsx';
        } else if (complianceType === 'sebi') {
            filename = 'sebi_compliance_report.xlsx';
        } else {
            filename = 'compliance_report.xlsx';
        }
        
        console.log('Downloading file:', filename);
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.URL.revokeObjectURL(url);
        console.log('Download triggered');
    })
    .catch(error => {
        console.error('Error downloading Excel:', error);
        showError('Failed to download Excel report');
    });
}

// Download compliance report as text (legacy)
function downloadReport() {
    if (!complianceReport) {
        showError('No report available to download');
        return;
    }
    
    const reportContent = generateReportContent();
    const blob = new Blob([reportContent], { type: 'text/plain' });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'dpdp-compliance-report.txt';
    a.click();
    window.URL.revokeObjectURL(url);
}

// Generate report content
function generateReportContent() {
    let content = 'DPDP ACT COMPLIANCE REPORT\n';
    content += '='.repeat(60) + '\n\n';
    
    content += `Compliance Score: ${complianceReport.overall_score}%\n`;
    content += `Risk Level: ${complianceReport.risk_level}\n`;
    content += `Total Records: ${complianceReport.total_records}\n`;
    content += `Total Columns: ${complianceReport.total_columns}\n\n`;
    
    content += 'PERSONAL DATA FIELDS\n';
    content += '-'.repeat(60) + '\n';
    if (complianceReport.personal_data_fields.length > 0) {
        complianceReport.personal_data_fields.forEach(field => {
            content += `• ${field}\n`;
        });
    } else {
        content += 'No personal data fields detected\n';
    }
    content += '\n';
    
    content += 'SENSITIVE PERSONAL DATA FIELDS\n';
    content += '-'.repeat(60) + '\n';
    if (complianceReport.sensitive_data_fields.length > 0) {
        complianceReport.sensitive_data_fields.forEach(field => {
            content += `• ${field}\n`;
        });
    } else {
        content += 'No sensitive data fields detected\n';
    }
    content += '\n';
    
    content += 'COMPLIANCE ISSUES\n';
    content += '-'.repeat(60) + '\n';
    if (complianceReport.compliance_issues.length > 0) {
        complianceReport.compliance_issues.forEach(issue => {
            content += `• ${issue}\n`;
        });
    } else {
        content += 'No compliance issues detected\n';
    }
    content += '\n';
    
    content += 'RECOMMENDATIONS\n';
    content += '-'.repeat(60) + '\n';
    complianceReport.detailed_recommendations.forEach(recommendation => {
        content += `• ${recommendation}\n`;
    });
    content += '\n';
    
    content += 'DETAILED ANALYSIS\n';
    content += '-'.repeat(60) + '\n';
    Object.entries(complianceReport.data_types).forEach(([field, type]) => {
        content += `${field}: ${type}\n`;
    });
    
    content += '\n' + '='.repeat(60);
    content += '\nGenerated by DPDP Compliance Checker';
    
    return content;
}

// Reset form
function resetForm() {
    currentFile = null;
    complianceReport = null;
    document.getElementById('fileInput').value = '';
    
    const resultsContainer = document.getElementById('resultsContainer');
    resultsContainer.style.display = 'none';
    resultsContainer.classList.remove('success-animation');
    
    document.getElementById('uploadArea').style.background = '#f8fafc';
    document.getElementById('uploadArea').style.borderColor = '#667eea';
    
    const loadingIndicator = document.getElementById('loadingIndicator');
    if (loadingIndicator) {
        loadingIndicator.remove();
    }
    
    const errorMessages = document.querySelectorAll('.error-message');
    errorMessages.forEach(msg => msg.remove());
    
    window.scrollTo({ top: 0, behavior: 'smooth' });
}

// Scroll to upload section
function scrollToUpload() {
    document.getElementById('upload').scrollIntoView({ behavior: 'smooth' });
}

// Scroll to features section
function scrollToFeatures() {
    document.getElementById('features').scrollIntoView({ behavior: 'smooth' });
}

// Setup navigation
function setupNavigation() {
    const navLinks = document.querySelectorAll('.nav a');
    
    // Define pages and their corresponding sections
    const pages = {
        '#home': ['hero', 'features', 'how-it-works', 'about'],
        '#dashboard': ['dashboard'],
        '#dpdp-checker': ['upload', 'results'],
        '#sebi-checker': ['upload', 'results'],
        '#device-audit': ['upload', 'results']
    };
    
    // Function to show a specific page
    function showPage(pageId) {
        // Hide all sections first
        const allSections = ['hero', 'dashboard', 'features', 'upload', 'results', 'how-it-works', 'about'];
        allSections.forEach(id => {
            const el = document.getElementById(id);
            if (el) {
                // Keep classes but hide them using display property
                if (id === 'dashboard' && el.classList.contains('hidden')) {
                    // Do nothing, dashboard has its own hidden class logic, but let's override for SPA
                    el.classList.remove('hidden');
                }
                el.style.display = 'none';
            }
        });
        
        // Show sections for the selected page
        const sectionsToShow = pages[pageId] || pages['#home'];
        sectionsToShow.forEach(id => {
            const el = document.getElementById(id);
            if (el) {
                el.style.display = 'block';
            }
        });
        
        // If results section is shown but there are no results, hide the inner container
        if (sectionsToShow.includes('results')) {
            const resultsContainer = document.getElementById('resultsContainer');
            if (!complianceReport || resultsContainer.style.display === 'none') {
               // Leave it as is, or hide if no report
            }
        }
        
        // Update nav active states
        navLinks.forEach(link => {
            if (link.getAttribute('href') === pageId) {
                link.style.color = '#fff';
                link.style.fontWeight = '600';
            } else {
                link.style.color = 'var(--text-light)';
                link.style.fontWeight = '400';
            }
        });
        
        // Handle specific checker type selection
        if (pageId === '#dpdp-checker') {
            const radio = document.querySelector('input[name="complianceType"][value="dpdp"]');
            if (radio) {
                radio.checked = true;
                currentComplianceType = 'dpdp';
                updateSampleDisplay();
            }
        } else if (pageId === '#sebi-checker') {
            const radio = document.querySelector('input[name="complianceType"][value="sebi"]');
            if (radio) {
                radio.checked = true;
                currentComplianceType = 'sebi';
                updateSampleDisplay();
            }
        } else if (pageId === '#device-audit') {
            const radio = document.querySelector('input[name="complianceType"][value="device"]');
            if (radio) {
                radio.checked = true;
                currentComplianceType = 'device';
                updateSampleDisplay();
            }
        }
        
        window.scrollTo({top: 0, behavior: 'smooth'});
    }

    // Default to home
    showPage('#home');

    navLinks.forEach(link => {
        link.addEventListener('click', function(e) {
            const href = this.getAttribute('href');
            
            if (pages[href]) {
                e.preventDefault();
                showPage(href);
            } else if (href.startsWith('#')) {
                // Fallback for internal links within the same page
                e.preventDefault();
                const target = document.querySelector(href);
                if (target) {
                    target.scrollIntoView({ behavior: 'smooth' });
                }
            }
        });
    });
}

// Initialize animations
function initializeAnimations() {
    const observerOptions = {
        threshold: 0.1,
        rootMargin: '0px 0px -50px 0px'
    };
    
    const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
            if (entry.isIntersecting) {
                entry.target.style.opacity = '1';
                entry.target.style.transform = 'translateY(0)';
            }
        });
    }, observerOptions);
    
    // Observe feature cards
    const featureCards = document.querySelectorAll('.feature-card');
    featureCards.forEach((card, index) => {
        card.style.opacity = '0';
        card.style.transform = 'translateY(20px)';
        card.style.transition = `all 0.5s ease ${index * 0.1}s`;
        observer.observe(card);
    });
    
    // Observe process steps
    const processSteps = document.querySelectorAll('.step');
    processSteps.forEach((step, index) => {
        step.style.opacity = '0';
        step.style.transform = 'translateY(20px)';
        step.style.transition = `all 0.5s ease ${index * 0.1}s`;
        observer.observe(step);
    });
    
    // Observe info cards
    const infoCards = document.querySelectorAll('.info-card');
    infoCards.forEach((card, index) => {
        card.style.opacity = '0';
        card.style.transform = 'translateY(20px)';
        card.style.transition = `all 0.5s ease ${index * 0.1}s`;
        observer.observe(card);
    });
}

// Add loading indicator styles dynamically
const style = document.createElement('style');
style.textContent = `
    .loading-container {
        position: fixed;
        top: 0;
        left: 0;
        width: 100%;
        height: 100%;
        background: rgba(0, 0, 0, 0.8);
        display: flex;
        justify-content: center;
        align-items: center;
        z-index: 9999;
        color: white;
        font-family: 'Inter', sans-serif;
    }
    
    .loading-spinner {
        text-align: center;
    }
    
    .spinner {
        width: 50px;
        height: 50px;
        border: 4px solid rgba(255, 255, 255, 0.3);
        border-top: 4px solid white;
        border-radius: 50%;
        animation: spin 1s linear infinite;
        margin: 0 auto 1rem;
    }
    
    .loading-spinner p {
        font-size: 1.1rem;
        font-weight: 500;
        color: #ffd700;
    }
    
    @keyframes spin {
        0% { transform: rotate(0deg); }
        100% { transform: rotate(360deg); }
    }
    
    .error-message {
        background: #fef2f2;
        border-left: 4px solid #ef4444;
        padding: 1rem 1.5rem;
        border-radius: 8px;
        margin-top: 1rem;
        display: flex;
        align-items: center;
        gap: 10px;
        color: #991b1b;
        font-weight: 500;
    }
    
    .error-content i {
        font-size: 1.2rem;
    }
`;
document.head.appendChild(style);

// ==========================================
// Dashboard Functions
// ==========================================

// Load dashboard data from API
async function loadDashboardData() {
    // Only load data if user is logged in
    if (!currentUser) {
        clearDashboard();
        return;
    }
    
    // Get API key if available
    const apiKey = getApiKey();
    const headers = {};
    if (apiKey) {
        headers['X-API-Key'] = apiKey;
    }
    
    try {
        // Fetch dashboard data
        const dashboardResponse = await fetch('/api/dashboard', { headers });
        let dashboardData = {};
        if (dashboardResponse.ok) {
            dashboardData = await dashboardResponse.json();
        }
        
        // Fetch recent history
        const historyResponse = await fetch('/api/history?limit=5', { headers });
        let recentChecks = [];
        if (historyResponse.ok) {
            recentChecks = await historyResponse.json();
        }
        
        // Fetch audit logs
        const auditResponse = await fetch('/api/audit/logs?limit=5', { headers });
        let auditLogs = [];
        if (auditResponse.ok) {
            const auditData = await auditResponse.json();
            auditLogs = auditData.logs || [];
        }
        
        // Combine data
        const combinedData = {
            ...dashboardData,
            recent_checks: recentChecks,
            audit_logs: auditLogs
        };
        
        updateDashboard(combinedData);
    } catch (error) {
        console.log('Dashboard not initialized:', error);
    }
}

// Update dashboard with data
function updateDashboard(data) {
    // Update stats cards
    if (data.compliance_stats) {
        document.getElementById('totalChecks').textContent = data.compliance_stats.total_checks || 0;
        document.getElementById('avgScore').textContent = (data.compliance_stats.average_score || 0).toFixed(1) + '%';
        document.getElementById('totalFiles').textContent = data.compliance_stats.total_checks || 0;
        document.getElementById('upcomingEvents').textContent = data.upcoming_events?.length || 0;
    }
    
    // Update charts
    const distribution = {
        high: data.compliance_stats?.by_risk_level?.High || 0,
        medium: data.compliance_stats?.by_risk_level?.Medium || 0,
        low: data.compliance_stats?.by_risk_level?.Low || 0
    };
    updateComplianceChart(distribution);
    
    // Create activity data from score trend
    const activityData = {
        labels: data.compliance_stats?.score_trend?.map(s => s.date) || [],
        values: data.compliance_stats?.score_trend?.map(s => s.score) || []
    };
    updateActivityChart(activityData);
    
    // Update recent checks list
    updateRecentChecks(data.recent_checks || []);
    
    // Update audit log
    updateAuditLog(data.audit_logs || []);
    
    // Update benchmarks
    updateBenchmarks({
        user_average: data.compliance_stats?.average_score,
        industry_average: 75,
        best_practice: 90
    });
}

// Create/Update Compliance Pie Chart
function updateComplianceChart(distribution) {
    const ctx = document.getElementById('compliancePieChart');
    if (!ctx) return;
    
    const data = distribution || { high: 0, medium: 0, low: 0 };
    
    if (compliancePieChart) {
        compliancePieChart.data.datasets[0].data = [data.high || 0, data.medium || 0, data.low || 0];
        compliancePieChart.update();
    } else {
        compliancePieChart = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['High Compliance', 'Medium Compliance', 'Low Compliance'],
                datasets: [{
                    data: [data.high || 0, data.medium || 0, data.low || 0],
                    backgroundColor: [
                        '#10b981',
                        '#f59e0b',
                        '#ef4444'
                    ],
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: {
                            padding: 20,
                            usePointStyle: true
                        }
                    }
                }
            }
        });
    }
}

// Create/Update Activity Bar Chart
function updateActivityChart(activityData) {
    const ctx = document.getElementById('activityBarChart');
    if (!ctx) return;
    
    const labels = activityData?.labels || ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
    const values = activityData?.values || [0, 0, 0, 0, 0, 0, 0];
    
    if (activityBarChart) {
        activityBarChart.data.labels = labels;
        activityBarChart.data.datasets[0].data = values;
        activityBarChart.update();
    } else {
        activityBarChart = new Chart(ctx, {
            type: 'bar',
            data: {
                labels: labels,
                datasets: [{
                    label: 'Compliance Checks',
                    data: values,
                    backgroundColor: 'rgba(102, 126, 234, 0.8)',
                    borderRadius: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        display: false
                    }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        ticks: {
                            stepSize: 1
                        }
                    }
                }
            }
        });
    }
}

// Update recent checks list
function updateRecentChecks(checks) {
    const container = document.getElementById('recentChecks');
    if (!container) return;
    
    if (!checks || checks.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <i class="fas fa-inbox"></i>
                <p>No compliance checks yet. Upload a file to get started!</p>
            </div>
        `;
        return;
    }
    
    container.innerHTML = checks.map(check => {
        const score = check.overall_score || check.score || 0;
        const scoreClass = score >= 80 ? 'high' : (score >= 50 ? 'medium' : 'low');
        const iconClass = check.compliance_type === 'dpdp' ? 'fa-user-shield' : 'fa-building-columns';
        const checkId = check.check_id || check.id || check.timestamp;
        
        return `
            <div class="activity-item">
                <div class="activity-icon info">
                    <i class="fas ${iconClass}"></i>
                </div>
                <div class="activity-content">
                    <div class="activity-title">${check.file_name}</div>
                    <div class="activity-meta">
                        <span>${formatDate(check.timestamp)}</span>
                        <span>${check.compliance_type?.toUpperCase() || 'DPDP'}</span>
                    </div>
                </div>
                <span class="activity-score ${scoreClass}">${score}%</span>
                <button class="btn-delete" onclick="deleteCheckRecord('${checkId}')" title="Delete this record">
                    <i class="fas fa-trash-alt"></i>
                </button>
            </div>
        `;
    }).join('');
}

// Update audit log
function updateAuditLog(logs) {
    const container = document.getElementById('auditLog');
    if (!container) return;
    
    if (!logs || logs.length === 0) {
        container.innerHTML = `
            <div class="empty-state">
                <i class="fas fa-clipboard-list"></i>
                <p>No audit events recorded yet.</p>
            </div>
        `;
        return;
    }
    
    container.innerHTML = logs.map(log => {
        const iconClass = getEventIcon(log.event_type);
        const iconBgClass = getEventBgClass(log.event_type);
        
        return `
            <div class="activity-item">
                <div class="activity-icon ${iconBgClass}">
                    <i class="fas ${iconClass}"></i>
                </div>
                <div class="activity-content">
                    <div class="activity-title">${log.description || log.event_type}</div>
                    <div class="activity-meta">
                        <span>${formatDate(log.timestamp)}</span>
                        <span>${log.status || 'completed'}</span>
                    </div>
                </div>
            </div>
        `;
    }).join('');
}

// Update benchmarks
function updateBenchmarks(benchmarks) {
    if (!benchmarks) return;
    
    const userBenchmark = document.getElementById('userBenchmark');
    const industryBenchmark = document.getElementById('industryBenchmark');
    const bestPractice = document.getElementById('bestPractice');
    
    if (userBenchmark && benchmarks.user_average !== undefined) {
        userBenchmark.textContent = benchmarks.user_average + '%';
    }
    if (industryBenchmark && benchmarks.industry_average !== undefined) {
        industryBenchmark.textContent = benchmarks.industry_average + '%';
    }
    if (bestPractice && benchmarks.best_practice !== undefined) {
        bestPractice.textContent = benchmarks.best_practice + '%';
    }
}

// Helper function to get event icon
function getEventIcon(eventType) {
    const icons = {
        'FILE_UPLOAD': 'fa-file-upload',
        'COMPLIANCE_CHECK': 'fa-clipboard-check',
        'REPORT_DOWNLOAD': 'fa-file-download',
        'USER_LOGIN': 'fa-sign-in-alt',
        'ERROR': 'fa-exclamation-circle',
        'WARNING': 'fa-exclamation-triangle'
    };
    return icons[eventType] || 'fa-info-circle';
}

// Helper function to get event background class
function getEventBgClass(eventType) {
    const classes = {
        'FILE_UPLOAD': 'info',
        'COMPLIANCE_CHECK': 'success',
        'REPORT_DOWNLOAD': 'info',
        'USER_LOGIN': 'success',
        'ERROR': 'danger',
        'WARNING': 'warning'
    };
    return classes[eventType] || 'info';
}

// Helper function to format date
function formatDate(dateString) {
    if (!dateString) return '';
    const date = new Date(dateString);
    const now = new Date();
    const diff = now - date;
    
    // Less than 1 minute
    if (diff < 60000) {
        return 'Just now';
    }
    // Less than 1 hour
    if (diff < 3600000) {
        return Math.floor(diff / 60000) + ' min ago';
    }
    // Less than 24 hours
    if (diff < 86400000) {
        return Math.floor(diff / 3600000) + ' hours ago';
    }
    // Less than 7 days
    if (diff < 604800000) {
        return Math.floor(diff / 86400000) + ' days ago';
    }
    // Otherwise show date
    return date.toLocaleDateString('en-IN', { 
        day: 'numeric', 
        month: 'short', 
        year: 'numeric' 
    });
}

// Refresh dashboard data
function refreshDashboard() {
    // Refresh dashboard stats if the dashboard section is visible
    const dashboard = document.getElementById('dashboard');
    if (dashboard && dashboard.style.display !== 'none') {
        // Dashboard is visible, update would go here
        console.log('Dashboard refreshed after compliance check.');
    }
}

// ==========================================
// Authentication Functions
// ==========================================

// Check authentication status
async function checkAuthStatus() {
    try {
        const response = await fetch('/api/auth/check');
        const data = await response.json();
        
        if (data.authenticated && data.user) {
            currentUser = data.user;
            updateUIForLoggedInUser(data.user);
            
            // Show dashboard, hide features for logged in user
            const dashboard = document.getElementById('dashboard');
            const features = document.getElementById('features');
            if (dashboard) dashboard.classList.remove('hidden');
            if (features) features.classList.add('hidden');
        } else {
            currentUser = null;
            updateUIForLoggedOutUser();
            
            // Show features, hide dashboard for logged out user
            const dashboard = document.getElementById('dashboard');
            const features = document.getElementById('features');
            if (dashboard) dashboard.classList.add('hidden');
            if (features) features.classList.remove('hidden');
        }
        
        // Check API key status
        checkApiKeyStatus();
    } catch (error) {
        console.log('Auth check failed:', error);
        updateUIForLoggedOutUser();
    }
}

// Update UI for logged in user
function updateUIForLoggedInUser(user) {
    document.getElementById('loggedOutButtons').style.display = 'none';
    document.getElementById('loggedInUser').style.display = 'block';
    document.getElementById('userName').textContent = user.full_name || user.email;
}

// Update UI for logged out user
function updateUIForLoggedOutUser() {
    document.getElementById('loggedOutButtons').style.display = 'flex';
    document.getElementById('loggedInUser').style.display = 'none';
}

// ==========================================
// API Key Functions
// ==========================================

// Check if API key exists on load
function checkApiKeyStatus() {
    const storedKey = localStorage.getItem('user_api_key');
    const indicator = document.getElementById('apiKeyIndicator');
    if (indicator) {
        indicator.style.display = storedKey ? 'inline' : 'none';
    }
}

// Open API key modal
function openApiKeyModal() {
    const modal = document.getElementById('apiKeyModal');
    modal.classList.add('active');
    
    // Load existing API key if any
    const storedKey = localStorage.getItem('user_api_key');
    const input = document.getElementById('apiKeyInput');
    if (input && storedKey) {
        input.value = storedKey;
    }
    
    // Clear status
    const status = document.getElementById('apiKeyStatus');
    if (status) {
        status.textContent = '';
        status.className = 'api-key-status';
    }
}

// Close API key modal
function closeApiKeyModal() {
    const modal = document.getElementById('apiKeyModal');
    modal.classList.remove('active');
    
    // Clear input
    document.getElementById('apiKeyInput').value = '';
}

// Toggle API key visibility
function toggleApiKeyVisibility() {
    const input = document.getElementById('apiKeyInput');
    const icon = document.getElementById('apiKeyToggleIcon');
    
    if (input.type === 'password') {
        input.type = 'text';
        icon.className = 'fas fa-eye-slash';
    } else {
        input.type = 'password';
        icon.className = 'fas fa-eye';
    }
}

// Save API key
function saveApiKey(event) {
    event.preventDefault();
    
    const input = document.getElementById('apiKeyInput');
    const status = document.getElementById('apiKeyStatus');
    const apiKey = input.value.trim();
    
    if (!apiKey) {
        status.textContent = 'Please enter an API key';
        status.className = 'api-key-status error';
        return;
    }
    
    // Save to localStorage
    localStorage.setItem('user_api_key', apiKey);
    
    status.textContent = 'API key saved successfully';
    status.className = 'api-key-status success';
    
    // Update indicator
    const indicator = document.getElementById('apiKeyIndicator');
    if (indicator) {
        indicator.style.display = 'inline';
    }
    
    // Close modal after short delay
    setTimeout(() => {
        closeApiKeyModal();
    }, 1500);
}

// Clear API key
function clearApiKey() {
    const input = document.getElementById('apiKeyInput');
    const status = document.getElementById('apiKeyStatus');
    
    localStorage.removeItem('user_api_key');
    input.value = '';
    
    status.textContent = 'API key cleared';
    status.className = 'api-key-status success';
    
    // Update indicator
    const indicator = document.getElementById('apiKeyIndicator');
    if (indicator) {
        indicator.style.display = 'none';
    }
}

// Get API key for requests
function getApiKey() {
    return localStorage.getItem('user_api_key');
}

// ==========================================
// Server API Data Fetch Functions
// ==========================================

// Toggle server API key visibility
function toggleServerApiKeyVisibility() {
    const input = document.getElementById('serverApiKey');
    const icon = document.getElementById('serverApiKeyToggleIcon');
    
    if (input.type === 'password') {
        input.type = 'text';
        icon.className = 'fas fa-eye-slash';
    } else {
        input.type = 'password';
        icon.className = 'fas fa-eye';
    }
}

// Fetch data from server API
async function fetchApiData(event) {
    event.preventDefault();
    
    const apiUrl = document.getElementById('serverApiUrl').value.trim();
    const status = document.getElementById('apiFetchStatus');
    const preview = document.getElementById('fetchedDataPreview');
    
    if (!apiUrl) {
        status.textContent = 'Please enter an API endpoint URL';
        status.className = 'api-fetch-status error';
        return;
    }
    
    showLoading(true, 'Fetching data from API...');
    
    try {
        // Use proxy route to avoid CORS issues
        const response = await fetch('/api/proxy-fetch', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ url: apiUrl })
        });
        
        if (!response.ok) {
            const errorData = await response.json();
            throw new Error(errorData.error || `HTTP error! status: ${response.status}`);
        }
        
        const result = await response.json();
        const data = result.data;
        
        // Store fetched data
        fetchedApiData = data;
        
        // Determine record count
        let recordCount = 0;
        if (Array.isArray(data)) {
            recordCount = data.length;
        } else if (data.records && Array.isArray(data.records)) {
            recordCount = data.records.length;
        } else if (data.data && Array.isArray(data.data)) {
            recordCount = data.data.length;
        } else {
            // Single record
            recordCount = 1;
        }
        
        // Update preview
        document.getElementById('fetchedRecordsCount').textContent = recordCount;
        preview.style.display = 'block';
        
        status.textContent = 'Data fetched successfully!';
        status.className = 'api-fetch-status success';
        
        showLoading(false);
        
    } catch (error) {
        showLoading(false);
        status.textContent = 'Failed to fetch data: ' + error.message;
        status.className = 'api-fetch-status error';
        console.error('API fetch error:', error);
    }
}

// Check compliance for fetched data
async function checkFetchedDataCompliance(type) {
    if (!fetchedApiData) {
        showError('No data available. Please fetch data first.');
        return;
    }
    
    // Check if user is logged in
    if (!currentUser) {
        openAuthModal('login');
        showError('Please login to perform compliance checks');
        return;
    }
    
    let loadingMessage = 'Analyzing data for DPDP compliance...';

    if (type === 'sebi') {
        loadingMessage = 'Analyzing data for SEBI compliance...';
    } else if (type === 'both') {
        loadingMessage = 'Analyzing data for DPDP & SEBI compliance...';
    }

    showLoading(true, loadingMessage);

    try {
        // Get user's API key if available
        const userApiKey = getApiKey();
        const headers = {
            'Content-Type': 'application/json'
        };
        if (userApiKey) {
            headers['X-API-Key'] = userApiKey;
        }

        if (type === 'both') {
            console.log('Starting both compliance checks...');
            // Check both DPDP and SEBI compliance
            const dpdpResponse = await fetch('/api/compliance/dpdp', {
                method: 'POST',
                headers: headers,
                body: JSON.stringify(fetchedApiData)
            });

            const sebiResponse = await fetch('/api/compliance/sebi', {
                method: 'POST',
                headers: headers,
                body: JSON.stringify(fetchedApiData)
            });

            const dpdpResult = await dpdpResponse.json();
            const sebiResult = await sebiResponse.json();

            console.log('Both results received:', { dpdp: dpdpResult, sebi: sebiResult });
            displayBothResults('API Data', { dpdp: dpdpResult, sebi: sebiResult });
        } else if (type === 'dpdp') {
            // Check DPDP compliance only
            const response = await fetch('/api/compliance/dpdp', {
                method: 'POST',
                headers: headers,
                body: JSON.stringify(fetchedApiData)
            });
            
            if (!response.ok) {
                const errorText = await response.text();
                throw new Error(errorText || 'Server error');
            }
            
            const result = await response.json();
            complianceReport = result;
            displayResults('API Data');
        } else if (type === 'sebi') {
            // Check SEBI compliance only
            console.log('Starting SEBI compliance check...');
            const response = await fetch('/api/compliance/sebi', {
                method: 'POST',
                headers: headers,
                body: JSON.stringify(fetchedApiData)
            });

            if (!response.ok) {
                const errorText = await response.text();
                console.log('SEBI API call failed:', errorText);
                throw new Error(errorText || 'Server error');
            }

            const result = await response.json();
            console.log('SEBI result received:', result);
            complianceReport = result;
            displayResults('API Data');
        }
        
        showLoading(false);
        
    } catch (error) {
        showLoading(false);
        showError('Failed to check compliance: ' + error.message);
        console.error('Compliance check error:', error);
    }
}

// Open auth modal
function openAuthModal(formType = 'login') {
    const modal = document.getElementById('authModal');
    modal.classList.add('active');
    
    if (formType === 'register') {
        showRegisterForm();
    } else {
        showLoginForm();
    }
}

// Close auth modal
function closeAuthModal() {
    const modal = document.getElementById('authModal');
    modal.classList.remove('active');
    
    // Clear forms
    document.getElementById('loginEmail').value = '';
    document.getElementById('loginPassword').value = '';
    document.getElementById('registerName').value = '';
    document.getElementById('registerEmail').value = '';
    document.getElementById('registerOrg').value = '';
    document.getElementById('registerPassword').value = '';
    document.getElementById('registerConfirm').value = '';
}

// Show login form
function showLoginForm() {
    document.getElementById('loginForm').style.display = 'block';
    document.getElementById('registerForm').style.display = 'none';
}

// Show register form
function showRegisterForm() {
    document.getElementById('loginForm').style.display = 'none';
    document.getElementById('registerForm').style.display = 'block';
}

// Handle login
async function handleLogin(event) {
    event.preventDefault();
    
    const email = document.getElementById('loginEmail').value;
    const password = document.getElementById('loginPassword').value;
    
    try {
        const response = await fetch('/api/auth/login', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ email, password })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            currentUser = data.user;
            updateUIForLoggedInUser(data.user);
            closeAuthModal();
            showSuccess('Login successful! Welcome back.');
            
            // Show dashboard, hide features after login
            const dashboard = document.getElementById('dashboard');
            const features = document.getElementById('features');
            if (dashboard) dashboard.classList.remove('hidden');
            if (features) features.classList.add('hidden');
            
            // Check API key status
            checkApiKeyStatus();
            
            refreshDashboard();
        } else {
            showError(data.error || 'Login failed');
        }
    } catch (error) {
        showError('Login failed: ' + error.message);
    }
}

// Handle register
async function handleRegister(event) {
    event.preventDefault();
    
    const full_name = document.getElementById('registerName').value;
    const email = document.getElementById('registerEmail').value;
    const organization = document.getElementById('registerOrg').value;
    const password = document.getElementById('registerPassword').value;
    const confirm = document.getElementById('registerConfirm').value;
    
    // Validate passwords match
    if (password !== confirm) {
        showError('Passwords do not match');
        return;
    }
    
    try {
        const response = await fetch('/api/auth/register', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ 
                email, 
                password, 
                full_name,
                organization 
            })
        });
        
        const data = await response.json();
        
        if (response.ok) {
            showSuccess('Registration successful! Please login.');
            showLoginForm();
            document.getElementById('loginEmail').value = email;
        } else {
            showError(data.error || 'Registration failed');
        }
    } catch (error) {
        showError('Registration failed: ' + error.message);
    }
}

// Handle logout
async function handleLogout() {
    try {
        const response = await fetch('/api/auth/logout', {
            method: 'POST'
        });
        
        currentUser = null;
        updateUIForLoggedOutUser();
        
        // Show features, hide dashboard on logout
        const dashboard = document.getElementById('dashboard');
        const features = document.getElementById('features');
        if (dashboard) dashboard.classList.add('hidden');
        if (features) features.classList.remove('hidden');
        
        // Clear dashboard data on logout
        clearDashboard();
        showSuccess('Logged out successfully');
    } catch (error) {
        showError('Logout failed: ' + error.message);
    }
}

// Clear dashboard data
function clearDashboard() {
    document.getElementById('totalChecks').textContent = '0';
    document.getElementById('avgScore').textContent = '0%';
    document.getElementById('totalFiles').textContent = '0';
    document.getElementById('upcomingEvents').textContent = '0';
    
    // Clear charts
    if (compliancePieChart) {
        compliancePieChart.data.datasets[0].data = [0, 0, 0];
        compliancePieChart.update();
    }
    if (activityBarChart) {
        activityBarChart.data.labels = [];
        activityBarChart.data.datasets[0].data = [];
        activityBarChart.update();
    }
    
    // Clear recent checks
    document.getElementById('recentChecks').innerHTML = `
        <div class="empty-state">
            <i class="fas fa-inbox"></i>
            <p>No compliance checks yet. Upload a file to get started!</p>
        </div>
    `;
    
    // Clear audit log
    document.getElementById('auditLog').innerHTML = `
        <div class="empty-state">
            <i class="fas fa-clipboard-list"></i>
            <p>No audit events recorded yet.</p>
        </div>
    `;
    
    // Reset benchmarks
    document.getElementById('userBenchmark').textContent = '--';
}

// Reset dashboard data
async function resetDashboardData() {
    if (!currentUser) {
        showError('Please login to reset dashboard');
        return;
    }
    
    if (!confirm('Are you sure you want to reset all dashboard data? This will clear all your compliance history and audit logs.')) {
        return;
    }
    
    try {
        const response = await fetch('/api/dashboard/reset', {
            method: 'POST'
        });
        
        if (response.ok) {
            clearDashboard();
            showSuccess('Dashboard data reset successfully');
        } else {
            const data = await response.json();
            showError(data.error || 'Failed to reset dashboard');
        }
    } catch (error) {
        showError('Failed to reset dashboard: ' + error.message);
    }
}

// Toggle user dropdown
function toggleUserDropdown() {
    const dropdown = document.getElementById('userDropdown');
    const btn = document.querySelector('.user-menu-btn');
    
    dropdown.classList.toggle('active');
    btn.classList.toggle('active');
}

// Show user profile (placeholder)
function showUserProfile() {
    if (currentUser) {
        alert(`Profile\n\nName: ${currentUser.full_name || 'N/A'}\nEmail: ${currentUser.email}\nRole: ${currentUser.role}`);
    }
    document.getElementById('userDropdown').classList.remove('active');
}

// Handle change password
function handleChangePassword() {
    const currentPassword = prompt('Enter current password:');
    if (!currentPassword) return;
    
    const newPassword = prompt('Enter new password (min 8 characters):');
    if (!newPassword || newPassword.length < 8) {
        alert('Password must be at least 8 characters');
        return;
    }
    
    fetch('/api/auth/change-password', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            current_password: currentPassword,
            new_password: newPassword
        })
    })
    .then(response => response.json())
    .then(data => {
        if (data.message) {
            alert('Password changed successfully');
        } else {
            alert(data.error || 'Failed to change password');
        }
    })
    .catch(error => {
        alert('Error: ' + error.message);
    });
    
    document.getElementById('userDropdown').classList.remove('active');
}

// Show success message
function showSuccess(message) {
    // Create toast notification
    const toast = document.createElement('div');
    toast.className = 'toast toast-success';
    toast.innerHTML = `<i class="fas fa-check-circle"></i> ${message}`;
    document.body.appendChild(toast);
    
    setTimeout(() => toast.classList.add('show'), 10);
    setTimeout(() => {
        toast.classList.remove('show');
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}

// Add toast styles dynamically
const toastStyles = document.createElement('style');
toastStyles.textContent = `
    .toast {
        position: fixed;
        bottom: 20px;
        right: 20px;
        padding: 15px 25px;
        border-radius: 8px;
        color: white;
        font-weight: 500;
        display: flex;
        align-items: center;
        gap: 10px;
        transform: translateX(150%);
        transition: transform 0.3s ease;
        z-index: 3000;
    }
    
    .toast.show {
        transform: translateX(0);
    }
    
    .toast-success {
        background: #10b981;
    }
    
.toast-error {
        background: #ef4444;
    }
    
    .btn-delete {
        background: none;
        border: none;
        color: #ef4444;
        cursor: pointer;
        padding: 5px 10px;
        font-size: 14px;
        opacity: 0.6;
        transition: opacity 0.2s, color 0.2s;
    }
    
    .btn-delete:hover {
        opacity: 1;
        color: #dc2626;
    }
 `;
document.head.appendChild(toastStyles);

// Delete a compliance check record
async function deleteCheckRecord(checkId) {
    if (!currentUser) {
        showError('Please login to delete records');
        return;
    }
    
    if (!confirm('Are you sure you want to delete this compliance check record?')) {
        return;
    }
    
    try {
        const response = await fetch('/api/history/delete', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ check_id: checkId })
        });
        
        if (response.ok) {
            const data = await response.json();
            if (data.success) {
                showSuccess('Record deleted successfully');
                loadDashboardData();
            } else {
                showError(data.message || 'Failed to delete record');
            }
        } else {
            const data = await response.json();
            showError(data.error || 'Failed to delete record');
        }
    } catch (error) {
        showError('Failed to delete record: ' + error.message);
    }
}

// Switch between JSON and URL input tabs
function switchApiInputTab(tab) {
    const jsonTab = document.getElementById('apiTabJson');
    const urlTab = document.getElementById('apiTabUrl');
    const jsonContent = document.getElementById('apiInputJson');
    const urlContent = document.getElementById('apiInputUrl');
    
    if (tab === 'json') {
        jsonTab.classList.add('active');
        urlTab.classList.remove('active');
        jsonContent.style.display = 'block';
        urlContent.style.display = 'none';
    } else {
        urlTab.classList.add('active');
        jsonTab.classList.remove('active');
        urlContent.style.display = 'block';
        jsonContent.style.display = 'none';
    }
}

// Fetch and ingest data via API
async function fetchAndIngestData() {
    const statusEl = document.getElementById('apiIngestStatus');
    const apiKey = getApiKey();
    
    if (!apiKey) {
        statusEl.textContent = 'Please configure your API key first. Click "API Key" button in the header.';
        statusEl.className = 'api-ingest-status error';
        return;
    }
    
    const activeTab = document.querySelector('.api-tab-btn.active').textContent.includes('JSON') ? 'json' : 'url';
    let data;
    
    if (activeTab === 'json') {
        const jsonInput = document.getElementById('apiJsonData').value.trim();
        if (!jsonInput) {
            statusEl.textContent = 'Please enter JSON data';
            statusEl.className = 'api-ingest-status error';
            return;
        }
        try {
            data = JSON.parse(jsonInput);
        } catch (e) {
            statusEl.textContent = 'Invalid JSON format: ' + e.message;
            statusEl.className = 'api-ingest-status error';
            return;
        }
    } else {
        const url = document.getElementById('apiUrlData').value.trim();
        if (!url) {
            statusEl.textContent = 'Please enter a URL';
            statusEl.className = 'api-ingest-status error';
            return;
        }
        
        statusEl.textContent = 'Fetching data...';
        statusEl.className = 'api-ingest-status loading';
        
        try {
            const fetchResponse = await fetch(url, {
                headers: {
                    'X-API-Key': apiKey
                }
            });
            
            if (!fetchResponse.ok) {
                throw new Error('Failed to fetch: ' + fetchResponse.status);
            }
            
            data = await fetchResponse.json();
        } catch (e) {
            statusEl.textContent = 'Failed to fetch: ' + e.message;
            statusEl.className = 'api-ingest-status error';
            return;
        }
    }
    
    statusEl.textContent = 'Processing data...';
    statusEl.className = 'api-ingest-status loading';
    
    try {
        const response = await fetch('/api/ingest', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-API-Key': apiKey
            },
            body: JSON.stringify(data)
        });
        
        const result = await response.json();
        
        if (!response.ok) {
            statusEl.textContent = result.error || 'Failed to process data';
            statusEl.className = 'api-ingest-status error';
            return;
        }
        
        statusEl.textContent = result.message || 'Data processed successfully';
        statusEl.className = 'api-ingest-status success';
        
        // Display the transformed data and compliance buttons
        displayApiResults(result);
        
    } catch (error) {
        statusEl.textContent = 'Error: ' + error.message;
        statusEl.className = 'api-ingest-status error';
    }
}

// Display API results with compliance buttons
function displayApiResults(result) {
    const resultsContainer = document.getElementById('resultsContainer');
    const resultsFileName = document.getElementById('resultsFileName');
    const scoreCard = resultsContainer.querySelector('.score-card');
    
    if (!resultsContainer) return;
    
    resultsContainer.style.display = 'block';
    resultsFileName.textContent = 'API Data Ingestion - ' + new Date().toLocaleString();
    
    // Show transformed data
    const transformedData = JSON.stringify(result.transformed_data, null, 2);
    
    // Update score card with basic info
    if (scoreCard) {
        scoreCard.innerHTML = `
            <div class="score-value">API</div>
            <div class="score-label">Data Transformed</div>
            <div class="score-details">${result.transformed_data ? Object.keys(result.transformed_data).length : 0} fields mapped</div>
        `;
    }
    
    // Show compliance buttons
    const existingButtons = document.querySelector('.compliance-buttons');
    if (existingButtons) {
        existingButtons.remove();
    }
    
    const buttonsHtml = `
        <div class="compliance-buttons">
            ${result.buttons && result.buttons.some(b => b.label.includes('SEBI')) ? `
                <button class="compliance-btn sebi" onclick="checkSebiComplianceFromApi()">
                    <i class="fas fa-building-columns"></i> Check SEBI Compliance
                </button>
            ` : ''}
            ${result.buttons && result.buttons.some(b => b.label.includes('DPDP')) ? `
                <button class="compliance-btn dpdp" onclick="checkDpdpComplianceFromApi()">
                    <i class="fas fa-user-shield"></i> Check DPDP Act Compliance
                </button>
            ` : ''}
        </div>
    `;
    
    scoreCard.insertAdjacentHTML('afterend', buttonsHtml);
    
    // Scroll to results
    resultsContainer.scrollIntoView({ behavior: 'smooth' });
}

// Check SEBI compliance from API data
async function checkSebiComplianceFromApi() {
    const apiKey = getApiKey();
    if (!apiKey) {
        showError('Please configure your API key first');
        return;
    }
    
    try {
        const response = await fetch('/api/compliance/sebi', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-API-Key': apiKey
            },
            body: JSON.stringify({})
        });
        
        const result = await response.json();
        
        if (!response.ok) {
            showError(result.error || 'Failed to check SEBI compliance');
            return;
        }
        
        displayComplianceResult(result, 'SEBI');
        
    } catch (error) {
        showError('Error: ' + error.message);
    }
}

// Check DPDP compliance from API data
async function checkDpdpComplianceFromApi() {
    const apiKey = getApiKey();
    if (!apiKey) {
        showError('Please configure your API key first');
        return;
    }
    
    try {
        const response = await fetch('/api/compliance/dpdp', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-API-Key': apiKey
            },
            body: JSON.stringify({})
        });
        
        const result = await response.json();
        
        if (!response.ok) {
            showError(result.error || 'Failed to check DPDP compliance');
            return;
        }
        
        displayComplianceResult(result, 'DPDP');
        
    } catch (error) {
        showError('Error: ' + error.message);
    }
}

// Display compliance result
function displayComplianceResult(result, type) {
    const resultsContainer = document.getElementById('resultsContainer');
    if (!resultsContainer) return;
    
    resultsContainer.style.display = 'block';
    document.getElementById('resultsFileName').textContent = type + ' Compliance Check - ' + new Date().toLocaleString();
    
    const scoreCard = resultsContainer.querySelector('.score-card');
    if (scoreCard) {
        const score = type === 'SEBI' ? (result.overall_score || result.weighted_score || 0) : (result.overall_score || 0);
        const riskLevel = result.risk_level || 'Unknown';
        
        scoreCard.innerHTML = `
            <div class="score-value">${score}</div>
            <div class="score-label">${type} Compliance Score</div>
            <div class="score-details">Risk Level: ${riskLevel}</div>
        `;
    }
    
    resultsContainer.scrollIntoView({ behavior: 'smooth' });
    showSuccess(type + ' compliance check completed');
}
