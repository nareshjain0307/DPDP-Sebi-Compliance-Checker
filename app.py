from flask import Flask, request, jsonify, send_file, send_from_directory, g, make_response
from flask_cors import CORS
import pandas as pd
import numpy as np
import os
import re
import uuid
import time
import hashlib
import secrets
import sys
from datetime import datetime, timedelta
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from dpdp_rules import (
    DPDP_ACT_2023_RULES, 
    SENSITIVE_DATA_CATEGORIES, 
    PERSONAL_DATA_IDENTIFIERS,
    COMPLIANCE_WEIGHTS,
    get_all_required_fields,
    get_rule_by_id,
    get_rules_by_severity
)
from sebi_rules import (
    SEBI_ICDR_RULES,
    SEBI_LODR_RULES,
    SEBI_PENALTIES,
    SEBI_COMPLIANCE_WEIGHTS,
    FINANCIAL_DATA_CATEGORIES,
    SEBI_REQUIRED_FIELDS,
    get_all_sebi_rules,
    get_sebi_rule_by_id,
    get_sebi_rules_by_severity,
    calculate_sebi_score
)
from report_generator import report_generator
from audit_database import audit_db

app = Flask(__name__)
CORS(app, supports_credentials=True)

# Secret key for session management
app.secret_key = secrets.token_hex(32)
app.config['SESSION_COOKIE_NAME'] = 'compliance_session'
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

UPLOAD_FOLDER = 'uploads'
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Serve index.html
@app.route('/')
def index():
    return send_from_directory('.', 'index.html')

# Serve static files
@app.route('/styles.css')
def serve_css():
    return send_from_directory('.', 'styles.css')

@app.route('/app.js')
def serve_js():
    return send_from_directory('.', 'app.js')

# Serve device audit scripts
@app.route('/device_audit_scripts/<script_name>')
def serve_device_audit_script(script_name):
    if script_name in ['linux_dpdp_audit.sh', 'windows_dpdp_audit.bat']:
        return send_from_directory('device_audit_scripts', script_name, as_attachment=True)
    return "Not found", 404

# Comprehensive DPDP Act 2023 Compliance Checker
class DPDPComplianceChecker:
    def __init__(self):
        self.rules = DPDP_ACT_2023_RULES
        self.sensitive_categories = SENSITIVE_DATA_CATEGORIES
        self.personal_identifiers = PERSONAL_DATA_IDENTIFIERS
        
    def check_compliance(self, file_path):
        try:
            # Read CSV file
            df = pd.read_csv(file_path)

            # Clean column names
            df.columns = [col.strip().lower() for col in df.columns]

            print(f"DEBUG DPDP checker: processing file {file_path}")
            print(f"DEBUG DPDP checker: DataFrame shape: {df.shape}")
            print(f"DEBUG DPDP checker: columns: {list(df.columns)[:10]}...")
            print(f"DEBUG DPDP checker: first row sample: {df.iloc[0].to_dict() if len(df) > 0 else 'no data'}")
            
            # Initialize comprehensive compliance report
            compliance_report = {
                'overall_score': 0,
                'total_columns': len(df.columns),
                'total_records': len(df),
                'data_types': {},
                'personal_data_fields': [],
                'sensitive_data_fields': [],
                'sensitive_data_categories': {},
                'compliance_status': {},
                'compliance_issues': [],
                'recommendations': [],
                'risk_assessment': [],
                'rule_violations': [],
                'penalties_applicable': [],
                'required_fields_missing': [],
                'data_principal_rights_status': {},
                'consent_compliance': {},
                'security_compliance': {},
                'cross_border_compliance': {},
                'children_data_compliance': {},
                'breach_notification_compliance': {}
            }
            
            # Step 1: Identify Personal Data Fields
            self._identify_personal_data(df, compliance_report)
            
            # Step 2: Identify Sensitive Personal Data
            self._identify_sensitive_data(df, compliance_report)
            
            # Step 3: Check Data Fiduciary Obligations (Section 4)
            self._check_fiduciary_obligations(df, compliance_report)
            
            # Step 4: Check Consent Requirements (Section 5-6)
            self._check_consent_requirements(df, compliance_report)
            
            # Step 5: Check Notice Requirements (Section 7)
            self._check_notice_requirements(df, compliance_report)
            
            # Step 6: Check Data Principal Rights (Section 8)
            self._check_data_principal_rights(df, compliance_report)
            
            # Step 7: Check Sensitive Data Handling (Section 9)
            self._check_sensitive_data_handling(df, compliance_report)
            
            # Step 8: Check Children's Data Protection (Section 10)
            self._check_children_data_protection(df, compliance_report)
            
            # Step 9: Check Cross-Border Transfer (Section 11)
            self._check_cross_border_transfer(df, compliance_report)
            
            # Step 10: Check DPO Requirements (Section 12)
            self._check_dpo_requirements(df, compliance_report)
            
            # Step 11: Check Data Audit Requirements (Section 13)
            self._check_audit_requirements(df, compliance_report)
            
            # Step 12: Check Breach Notification (Section 14)
            self._check_breach_notification(df, compliance_report)
            
            # Step 13: Check Grievance Redressal (Section 15)
            self._check_grievance_redressal(df, compliance_report)
            
            # Step 14: Calculate Overall Score
            compliance_report['overall_score'] = self._calculate_score(compliance_report)
            
            # Step 15: Determine Risk Level
            compliance_report['risk_level'] = self._determine_risk_level(compliance_report)
            
            # Step 16: Generate Recommendations
            compliance_report['detailed_recommendations'] = self._generate_recommendations(compliance_report)
            
            # Step 17: Identify Applicable Penalties
            compliance_report['penalties_applicable'] = self._identify_penalties(compliance_report)
            
            # Step 18: Add flat properties for backward compatibility with frontend
            self._add_flat_properties(compliance_report)
            
            return compliance_report
            
        except Exception as e:
            return {'error': str(e)}
    
    def _identify_personal_data(self, df, report):
        """Identify all personal data fields in the dataset"""
        all_identifiers = []
        for category, data in self.personal_identifiers.items():
            all_identifiers.extend(data['keywords'])
        
        for col in df.columns:
            col_lower = col.lower()
            if any(keyword in col_lower for keyword in all_identifiers):
                report['personal_data_fields'].append(col)
                report['data_types'][col] = str(df[col].dtype)
    
    def _identify_sensitive_data(self, df, report):
        """Identify sensitive personal data categories"""
        for category, data in self.sensitive_categories.items():
            keywords = data['keywords']
            found_fields = []
            for col in df.columns:
                col_lower = col.lower()
                if any(keyword in col_lower for keyword in keywords):
                    found_fields.append(col)
                    if col not in report['sensitive_data_fields']:
                        report['sensitive_data_fields'].append(col)
            
            if found_fields:
                report['sensitive_data_categories'][category] = {
                    'fields': found_fields,
                    'severity': data['severity'],
                    'description': data['description']
                }
    
    def _check_fiduciary_obligations(self, df, report):
        """Check Section 4 - Data Fiduciary Obligations"""
        obligations = self.rules['data_fiduciary_obligations']
        report['compliance_status']['data_fiduciary_obligations'] = {}
        
        # Check lawful processing
        lawful_fields = ['legal_basis', 'processing_purpose', 'purpose_specified']
        has_lawful = any(field in df.columns for field in lawful_fields)
        if has_lawful:
            report['compliance_status']['data_fiduciary_obligations']['lawful_processing'] = 'Implemented'
        else:
            report['compliance_status']['data_fiduciary_obligations']['lawful_processing'] = 'Missing'
            report['compliance_issues'].append('SEC-4(1)(a): No legal basis or processing purpose documented')
            report['rule_violations'].append({
                'rule': 'SEC-4(1)(a)',
                'description': 'Lawful processing basis not documented',
                'severity': 'critical'
            })
        
        # Check purpose limitation
        purpose_fields = ['processing_purpose', 'purpose_disclosed', 'purpose_consent']
        has_purpose = any(field in df.columns for field in purpose_fields)
        if has_purpose:
            report['compliance_status']['data_fiduciary_obligations']['purpose_limitation'] = 'Implemented'
        else:
            report['compliance_status']['data_fiduciary_obligations']['purpose_limitation'] = 'Missing'
            report['compliance_issues'].append('SEC-4(1)(b): Purpose limitation not documented')
        
        # Check data minimization
        if report['personal_data_fields']:
            report['compliance_status']['data_fiduciary_obligations']['data_minimization'] = 'Requires Review'
            report['recommendations'].append('SEC-4(2): Verify that all collected personal data is necessary for stated purpose')
        
        # Check storage limitation
        retention_fields = ['retention_period', 'expiry_date', 'deletion_policy', 'created_at', 'updated_at']
        has_retention = any(field in df.columns for field in retention_fields)
        if has_retention:
            report['compliance_status']['data_fiduciary_obligations']['storage_limitation'] = 'Implemented'
        else:
            report['compliance_status']['data_fiduciary_obligations']['storage_limitation'] = 'Missing'
            report['compliance_issues'].append('SEC-4(4): No retention period or expiry date specified')
            report['rule_violations'].append({
                'rule': 'SEC-4(4)',
                'description': 'Storage limitation not implemented',
                'severity': 'high'
            })
        
        # Check security safeguards
        security_fields = ['encryption', 'access_control', 'security_measures', 'data_encrypted']
        has_security = any(field in df.columns for field in security_fields)
        if has_security:
            security_col = next((col for col in df.columns if any(field in col for field in security_fields)), None)
            if security_col:
                security_status = df[security_col].value_counts()
                if True in security_status.values or 'TRUE' in security_status.index:
                    report['compliance_status']['data_fiduciary_obligations']['security_safeguards'] = 'Implemented'
                    report['security_compliance']['status'] = 'Implemented'
                else:
                    report['compliance_status']['data_fiduciary_obligations']['security_safeguards'] = 'Partial'
                    report['security_compliance']['status'] = 'Partial'
        else:
            report['compliance_status']['data_fiduciary_obligations']['security_safeguards'] = 'Not Implemented'
            report['security_compliance']['status'] = 'Missing'
            report['compliance_issues'].append('SEC-4(5): No security safeguards documented')
            report['rule_violations'].append({
                'rule': 'SEC-4(5)',
                'description': 'Security safeguards not implemented',
                'severity': 'critical',
                'max_penalty': '₹200 crore'
            })
    
    def _check_consent_requirements(self, df, report):
        """Check Section 5-6 - Consent Requirements"""
        report['consent_compliance'] = {}
        
        # Check for consent fields
        consent_fields = ['consent', 'consent_obtained', 'consent_given', 'agreement', 'permission']
        consent_col = None
        for col in df.columns:
            if any(field in col.lower() for field in consent_fields):
                consent_col = col
                break
        
        if consent_col:
            consent_status = df[consent_col].value_counts()
            
            # Check if all records have consent
            false_count = consent_status.get(False, 0) + consent_status.get('FALSE', 0) + consent_status.get('False', 0)
            true_count = consent_status.get(True, 0) + consent_status.get('TRUE', 0) + consent_status.get('True', 0)
            
            if false_count == 0 and true_count == len(df):
                report['consent_compliance']['status'] = 'Fully Implemented'
                report['consent_compliance']['consent_rate'] = '100%'
            elif false_count > 0:
                report['consent_compliance']['status'] = 'Partial'
                report['consent_compliance']['consent_rate'] = f"{(true_count/len(df))*100:.1f}%"
                report['consent_compliance']['records_without_consent'] = int(false_count)
                report['compliance_issues'].append(f'SEC-5(1)(a): {false_count} records processed without valid consent')
                report['rule_violations'].append({
                    'rule': 'SEC-5(1)(a)',
                    'description': f'{false_count} records without consent',
                    'severity': 'critical',
                    'max_penalty': '₹250 crore'
                })
        else:
            report['consent_compliance']['status'] = 'Missing'
            report['compliance_issues'].append('SEC-5(1)(a): No consent mechanism identified')
            report['rule_violations'].append({
                'rule': 'SEC-5(1)(a)',
                'description': 'Consent mechanism not implemented',
                'severity': 'critical',
                'max_penalty': '₹250 crore'
            })
        
        # Check consent quality attributes
        consent_quality_fields = {
            'consent_free': 'Consent must be freely given',
            'consent_specific': 'Consent must be specific to each purpose',
            'consent_informed': 'Consent must be informed',
            'consent_unambiguous': 'Consent must be unambiguous',
            'consent_withdrawal_mechanism': 'Consent withdrawal mechanism required'
        }
        
        for field, description in consent_quality_fields.items():
            if field in df.columns:
                report['consent_compliance'][field] = 'Documented'
            else:
                report['consent_compliance'][field] = 'Not Documented'
                report['required_fields_missing'].append(field)
    
    def _check_notice_requirements(self, df, report):
        """Check Section 7 - Notice Requirements"""
        notice_fields = {
            'fiduciary_name': 'Identity of data fiduciary',
            'fiduciary_contact': 'Contact details of fiduciary',
            'processing_purpose': 'Purpose of processing',
            'data_categories': 'Categories of personal data',
            'retention_period': 'Retention period',
            'rights_disclosed': 'Rights of data principal',
            'grievance_officer': 'Grievance officer details'
        }
        
        report['compliance_status']['notice_requirements'] = {}
        for field, description in notice_fields.items():
            if field in df.columns:
                report['compliance_status']['notice_requirements'][field] = 'Provided'
            else:
                report['compliance_status']['notice_requirements'][field] = 'Missing'
    
    def _check_data_principal_rights(self, df, report):
        """Check Section 8 - Data Principal Rights"""
        rights_fields = {
            'access_mechanism': 'Right to Access (SEC-8(1))',
            'correction_mechanism': 'Right to Correction (SEC-8(2))',
            'erasure_mechanism': 'Right to Erasure (SEC-8(3))',
            'portability_mechanism': 'Right to Portability (SEC-8(4))',
            'nomination_facility': 'Right to Nominate (SEC-8(5))'
        }
        
        report['data_principal_rights_status'] = {}
        for field, right in rights_fields.items():
            if field in df.columns:
                report['data_principal_rights_status'][right] = 'Implemented'
            else:
                report['data_principal_rights_status'][right] = 'Not Implemented'
                report['recommendations'].append(f'{right}: Implement mechanism for data principal rights')
    
    def _check_sensitive_data_handling(self, df, report):
        """Check Section 9 - Sensitive Personal Data"""
        if report['sensitive_data_fields']:
            report['risk_assessment'].append('High Risk: Sensitive personal data being processed')
            
            # Check for additional safeguards
            sensitive_safeguards = ['sensitive_data_encryption', 'access_restriction', 'explicit_consent_sensitive']
            has_safeguards = any(field in df.columns for field in sensitive_safeguards)
            
            if has_safeguards:
                report['compliance_status']['sensitive_data_handling'] = 'Safeguards Implemented'
            else:
                report['compliance_status']['sensitive_data_handling'] = 'Additional Safeguards Required'
                report['compliance_issues'].append('SEC-9(2): Additional safeguards required for sensitive personal data')
                report['rule_violations'].append({
                    'rule': 'SEC-9(2)',
                    'description': 'Sensitive data safeguards not implemented',
                    'severity': 'critical'
                })
            
            # Check for unmasked sensitive data
            for field in report['sensitive_data_fields']:
                if field in ['aadhaar', 'pan', 'bank_account', 'credit_card', 'debit_card', 'account_number']:
                    sample_data = df[field].head(5) if field in df.columns else []
                    if any(len(str(x)) > 4 and str(x).isdigit() for x in sample_data):
                        report['compliance_issues'].append(f'SEC-9(3): {field} field contains unmasked sensitive data')
    
    def _check_children_data_protection(self, df, report):
        """Check Section 10 - Children's Data Protection"""
        report['children_data_compliance'] = {}
        
        # Check for age-related fields
        age_fields = ['age', 'dob', 'date_of_birth', 'birth_date']
        has_age_data = any(field in df.columns for field in age_fields)
        
        if has_age_data:
            # Check if there are minors (under 18)
            age_col = next((col for col in df.columns if col in age_fields), None)
            if age_col:
                if age_col == 'age':
                    minors_count = len(df[df[age_col] < 18]) if df[age_col].dtype in ['int64', 'float64'] else 0
                else:
                    minors_count = 0  # Would need date calculation
                
                if minors_count > 0:
                    report['children_data_compliance']['minors_identified'] = minors_count
                    report['risk_assessment'].append(f'Critical: {minors_count} records of minors identified')
                    
                    # Check for parental consent
                    parental_consent_fields = ['parental_consent', 'guardian_consent', 'age_verification']
                    has_parental_consent = any(field in df.columns for field in parental_consent_fields)
                    
                    if has_parental_consent:
                        report['children_data_compliance']['parental_consent'] = 'Implemented'
                    else:
                        report['children_data_compliance']['parental_consent'] = 'Missing'
                        report['compliance_issues'].append('SEC-10(1): Verifiable parental consent required for children\'s data')
                        report['rule_violations'].append({
                            'rule': 'SEC-10(1)',
                            'description': 'Parental consent mechanism missing for minors',
                            'severity': 'critical',
                            'max_penalty': '₹200 crore'
                        })
        
        # Check for tracking/behavioral monitoring
        tracking_fields = ['tracking', 'behavioral_monitoring', 'profiling']
        has_tracking = any(field in df.columns for field in tracking_fields)
        if has_tracking:
            report['children_data_compliance']['tracking_status'] = 'Present - Review Required'
            report['compliance_issues'].append('SEC-10(2): Verify no tracking of children\'s data')
    
    def _check_cross_border_transfer(self, df, report):
        """Check Section 11 - Cross-Border Data Transfer"""
        report['cross_border_compliance'] = {}
        
        transfer_fields = ['cross_border_transfer', 'international_transfer', 'data_transfer', 'transfer_destination']
        has_transfer = any(field in df.columns for field in transfer_fields)
        
        if has_transfer:
            report['cross_border_compliance']['status'] = 'Transfer Documented'
            
            # Check for transfer safeguards
            safeguard_fields = ['transfer_agreement', 'standard_contractual_clauses', 'destination_protection_adequate']
            has_safeguards = any(field in df.columns for field in safeguard_fields)
            
            if has_safeguards:
                report['cross_border_compliance']['safeguards'] = 'Implemented'
            else:
                report['cross_border_compliance']['safeguards'] = 'Missing'
                report['compliance_issues'].append('SEC-11(3): Contractual safeguards required for cross-border transfer')
                report['rule_violations'].append({
                    'rule': 'SEC-11(3)',
                    'description': 'Cross-border transfer safeguards missing',
                    'severity': 'critical',
                    'max_penalty': '₹250 crore'
                })
        else:
            report['cross_border_compliance']['status'] = 'Not Applicable'
    
    def _check_dpo_requirements(self, df, report):
        """Check Section 12 - Data Protection Officer"""
        dpo_fields = ['data_protection_officer', 'dpo', 'dpo_appointed', 'protection_officer']
        has_dpo = any(field in df.columns for field in dpo_fields)

        if has_dpo:
            dpo_col = next((col for col in df.columns if any(field in col for field in dpo_fields)), None)
            if dpo_col:
                print(f"DEBUG DPO: checking column {dpo_col}")
                print(f"DEBUG DPO: unique values: {df[dpo_col].unique()}")
                print(f"DEBUG DPO: value counts: {df[dpo_col].value_counts().to_dict()}")

                dpo_status = df[dpo_col].value_counts()
                # Check for various true representations
                true_count = (dpo_status.get(True, 0) + dpo_status.get('TRUE', 0) + dpo_status.get('True', 0) +
                             dpo_status.get('true', 0) + dpo_status.get(1, 0) + dpo_status.get('1', 0))

                print(f"DEBUG DPO: true_count = {true_count}, total_rows = {len(df)}")

                if true_count == len(df):
                    report['compliance_status']['data_protection_officer'] = 'Implemented'
                elif true_count > 0:
                    report['compliance_status']['data_protection_officer'] = 'Partial'
                    report['compliance_issues'].append('SEC-12(1): DPO not appointed for all data processing activities')
                else:
                    report['compliance_status']['data_protection_officer'] = 'Missing'
        else:
            report['compliance_status']['data_protection_officer'] = 'Not Implemented'
            report['recommendations'].append('SEC-12(1): Appoint a Data Protection Officer for compliance oversight')
    
    def _check_audit_requirements(self, df, report):
        """Check Section 13 - Data Audit"""
        audit_fields = ['annual_audit', 'last_audit_date', 'independent_auditor', 'audit_trails']
        has_audit = any(field in df.columns for field in audit_fields)
        
        if has_audit:
            report['compliance_status']['data_audit'] = 'Implemented'
        else:
            report['compliance_status']['data_audit'] = 'Not Implemented'
            report['recommendations'].append('SEC-13(1): Conduct annual data audit by independent auditor')
    
    def _check_breach_notification(self, df, report):
        """Check Section 14 - Data Breach Notification"""
        breach_fields = ['breach_notification_process', 'breach_log', 'incident_response']
        has_breach_process = any(field in df.columns for field in breach_fields)
        
        if has_breach_process:
            report['breach_notification_compliance']['status'] = 'Implemented'
        else:
            report['breach_notification_compliance']['status'] = 'Missing'
            report['compliance_issues'].append('SEC-14(1): Data breach notification process not documented')
            report['rule_violations'].append({
                'rule': 'SEC-14(1)',
                'description': 'Breach notification process missing',
                'severity': 'critical',
                'max_penalty': '₹200 crore'
            })
    
    def _check_grievance_redressal(self, df, report):
        """Check Section 15 - Grievance Redressal"""
        grievance_fields = ['grievance_officer', 'grievance_contact', 'grievance_response_time']
        has_grievance = any(field in df.columns for field in grievance_fields)
        
        if has_grievance:
            report['compliance_status']['grievance_redressal'] = 'Implemented'
        else:
            report['compliance_status']['grievance_redressal'] = 'Not Implemented'
            report['recommendations'].append('SEC-15(1): Appoint grievance officer and establish redressal mechanism')
    
    def _calculate_score(self, report):
        """Calculate overall compliance score"""
        print(f"DEBUG _calculate_score: consent_compliance = {report.get('consent_compliance')}")
        print(f"DEBUG _calculate_score: compliance_status = {report.get('compliance_status')}")
        print(f"DEBUG _calculate_score: security_compliance = {report.get('security_compliance')}")
        print(f"DEBUG _calculate_score: sensitive_data_fields = {report.get('sensitive_data_fields')}")
        print(f"DEBUG _calculate_score: personal_data_fields = {report.get('personal_data_fields')}")
        
        score = 100
        
        # Start with positive scoring for implemented features
        # Add points for good compliance practices
        
        # Consent compliance (up to +20 points)
        consent_status = report.get('consent_compliance', {}).get('status', 'Missing')
        if consent_status == 'Fully Implemented':
            score += 0  # Already at 100, no deduction
        elif consent_status == 'Partial':
            score -= 10
        else:
            score -= 20
        
        # Data retention (up to +10 points)
        retention = report.get('compliance_status', {}).get('data_fiduciary_obligations', {}).get('storage_limitation', 'Missing')
        if retention == 'Implemented':
            pass  # No deduction
        elif retention == 'Incomplete':
            score -= 5
        else:
            score -= 10
        
        # Security measures (up to +15 points)
        security = report.get('security_compliance', {}).get('status', 'Missing')
        if security == 'Implemented':
            pass
        elif security == 'Partial':
            score -= 8
        else:
            score -= 15
        
        # DPO (up to +10 points)
        dpo = report.get('compliance_status', {}).get('data_protection_officer', 'Not Implemented')
        if dpo == 'Implemented':
            pass
        elif dpo == 'Partial':
            score -= 5
        else:
            score -= 10
        
        # Audit trails (up to +10 points)
        audit = report.get('compliance_status', {}).get('data_audit', 'Not Implemented')
        if audit == 'Implemented':
            pass
        else:
            score -= 10
        
        # Incident response (up to +10 points)
        incident = report.get('breach_notification_compliance', {}).get('status', 'Missing')
        if incident == 'Implemented':
            pass
        else:
            score -= 10
        
        # Grievance redressal (up to +5 points)
        grievance = report.get('compliance_status', {}).get('grievance_redressal', 'Not Implemented')
        if grievance == 'Implemented':
            pass
        else:
            score -= 5
        
        # Sensitive data handling (deduct if not properly handled)
        if report.get('sensitive_data_fields'):
            sensitive_handling = report.get('compliance_status', {}).get('sensitive_data_handling', 'Missing')
            if sensitive_handling != 'Safeguards Implemented':
                score -= 10
        
        # Personal data fields (minor deduction for having personal data without anonymization)
        if report.get('personal_data_fields'):
            score -= 5
        
        # Rule violations - smaller deductions
        for violation in report.get('rule_violations', []):
            severity = violation.get('severity', 'medium')
            if severity == 'critical':
                score -= 5
            elif severity == 'high':
                score -= 3
            else:
                score -= 2
        
        return max(0, min(100, score))
    
    def _determine_risk_level(self, report):
        """Determine overall risk level"""
        score = report['overall_score']
        if score >= 80:
            return 'Low'
        elif score >= 60:
            return 'Medium'
        elif score >= 40:
            return 'High'
        else:
            return 'Critical'
    
    def _generate_recommendations(self, report):
        """Generate comprehensive recommendations"""
        recommendations = []
        
        # Based on rule violations
        for violation in report.get('rule_violations', []):
            rule = violation.get('rule', '')
            desc = violation.get('description', '')
            recommendations.append(f'{rule}: {desc}')
        
        # General recommendations based on DPDP Act
        if report.get('personal_data_fields'):
            recommendations.append('Implement data anonymization/pseudonymization for personal data fields')
        
        if report.get('sensitive_data_fields'):
            recommendations.append('Implement end-to-end encryption for sensitive personal data')
            recommendations.append('Implement strict access controls for sensitive data')
            recommendations.append('Conduct Data Protection Impact Assessment (DPIA)')
        
        if report.get('consent_compliance', {}).get('status') != 'Fully Implemented':
            recommendations.append('Implement comprehensive consent management system')
            recommendations.append('Ensure consent is free, specific, informed, and unambiguous')
            recommendations.append('Provide consent withdrawal mechanism')
        
        recommendations.append('Appoint qualified Data Protection Officer (DPO)')
        recommendations.append('Establish data breach response procedures (72-hour notification)')
        recommendations.append('Implement audit trails for all data access and processing')
        recommendations.append('Conduct regular data protection training for employees')
        recommendations.append('Establish grievance redressal mechanism (48-hour acknowledgment, 30-day resolution)')
        recommendations.append('Document all processing activities and maintain records')
        recommendations.append('Implement data retention and deletion policies')
        
        return recommendations
    
    def _identify_penalties(self, report):
        """Identify applicable penalties based on violations"""
        penalties = []
        
        for violation in report.get('rule_violations', []):
            if 'max_penalty' in violation:
                penalties.append({
                    'rule': violation['rule'],
                    'description': violation['description'],
                    'max_penalty': violation['max_penalty']
                })
        
        return penalties
    
    def _add_flat_properties(self, report):
        """Add flat properties for backward compatibility with frontend"""
        # Anonymization status
        report['anonymization_status'] = report.get('compliance_status', {}).get('data_fiduciary_obligations', {}).get('data_minimization', 'Not Implemented')
        
        # Consent mechanism - flatten from consent_compliance
        consent_status = report.get('consent_compliance', {}).get('status', 'Missing')
        if consent_status == 'Fully Implemented':
            report['consent_mechanism'] = 'Implemented'
        elif consent_status == 'Partial':
            report['consent_mechanism'] = 'Partial'
        else:
            report['consent_mechanism'] = consent_status
        
        # Data retention
        report['data_retention'] = report.get('compliance_status', {}).get('data_fiduciary_obligations', {}).get('storage_limitation', 'Not Implemented')
        
        # Security measures
        report['security_measures'] = report.get('security_compliance', {}).get('status', 'Not Implemented')
        
        # Incident response
        report['incident_response'] = report.get('breach_notification_compliance', {}).get('status', 'Not Implemented')
        
        # Data protection officer
        report['data_protection_officer'] = report.get('compliance_status', {}).get('data_protection_officer', 'Not Implemented')
        
        # Cross border transfer
        report['cross_border_transfer'] = report.get('cross_border_compliance', {}).get('status', 'Not Applicable')
        
        # Audit trails
        report['audit_trails'] = report.get('compliance_status', {}).get('data_audit', 'Not Implemented')


checker = DPDPComplianceChecker()


# SEBI Compliance Checker Class
class SEBIComplianceChecker:
    """
    SEBI Compliance Checker for Pre-IPO Companies
    Implements ICDR Regulations 2018 and LODR Regulations 2015 compliance checks
    with weighted scoring based on rule importance
    """
    
    def __init__(self):
        self.icdr_rules = SEBI_ICDR_RULES
        self.lodr_rules = SEBI_LODR_RULES
        self.penalties = SEBI_PENALTIES
        self.weights = SEBI_COMPLIANCE_WEIGHTS
        self.financial_categories = FINANCIAL_DATA_CATEGORIES
        
    def check_compliance(self, file_path):
        """Main compliance check method"""
        try:
            df = pd.read_csv(file_path)
            df.columns = [col.strip().lower() for col in df.columns]
            
            compliance_report = {
                'overall_score': 0,
                'weighted_score': 0,
                'total_columns': len(df.columns),
                'total_records': len(df),
                'data_types': {},
                'compliance_type': 'SEBI',
                'company_info': {},
                'financial_data_fields': [],
                'governance_data_fields': [],
                'compliance_status': {},
                'compliance_issues': [],
                'recommendations': [],
                'risk_assessment': [],
                'rule_violations': [],
                'penalties_applicable': [],
                'required_fields_missing': [],
                'category_scores': {},
                'eligibility_status': {},
                'financial_disclosures': {},
                'capital_structure': {},
                'governance_compliance': {},
                'audit_compliance': {},
                'legal_compliance': {}
            }
            
            # Step 1: Identify Company Information
            self._identify_company_info(df, compliance_report)
            
            # Step 2: Identify Financial Data Fields
            self._identify_financial_data(df, compliance_report)
            
            # Step 3: Check Eligibility Requirements (ICDR)
            self._check_eligibility_requirements(df, compliance_report)
            
            # Step 4: Check Financial Disclosures (ICDR)
            self._check_financial_disclosures(df, compliance_report)
            
            # Step 5: Check Capital Structure (ICDR)
            self._check_capital_structure(df, compliance_report)
            
            # Step 6: Check Board Composition (LODR)
            self._check_board_composition(df, compliance_report)
            
            # Step 7: Check Board Committees (LODR)
            self._check_board_committees(df, compliance_report)
            
            # Step 8: Check Disclosure Requirements (LODR)
            self._check_disclosure_requirements(df, compliance_report)
            
            # Step 9: Check Audit Requirements (LODR)
            self._check_audit_requirements(df, compliance_report)
            
            # Step 10: Check Legal Requirements
            self._check_legal_requirements(df, compliance_report)
            
            # Step 11: Check Use of Proceeds (ICDR)
            self._check_use_of_proceeds(df, compliance_report)
            
            # Step 12: Check Material Documents (ICDR)
            self._check_material_documents(df, compliance_report)
            
            # Step 13: Calculate Weighted Score
            compliance_report['category_scores'] = self._calculate_category_scores(compliance_report)
            compliance_report['overall_score'] = self._calculate_overall_score(compliance_report)
            compliance_report['weighted_score'] = compliance_report['overall_score']
            
            # Step 14: Determine Risk Level
            compliance_report['risk_level'] = self._determine_risk_level(compliance_report)
            
            # Step 15: Generate Recommendations
            compliance_report['detailed_recommendations'] = self._generate_recommendations(compliance_report)
            
            # Step 16: Identify Applicable Penalties
            compliance_report['penalties_applicable'] = self._identify_penalties(compliance_report)
            
            # Step 17: Add flat properties for frontend compatibility
            self._add_flat_properties(compliance_report)
            
            return compliance_report
            
        except Exception as e:
            return {'error': str(e)}
    
    def _identify_company_info(self, df, report):
        """Identify company information from dataset"""
        company_fields = ['company_name', 'cin_number', 'company_type', 'industry', 'sector']
        for field in company_fields:
            if field in df.columns:
                report['company_info'][field] = df[field].iloc[0] if len(df) > 0 else 'Not Provided'
                report['data_types'][field] = str(df[field].dtype)
    
    def _identify_financial_data(self, df, report):
        """Identify financial and governance data fields"""
        for category, data in self.financial_categories.items():
            keywords = data['keywords']
            for col in df.columns:
                col_lower = col.lower()
                if any(keyword in col_lower for keyword in keywords):
                    if category in ['revenue_data', 'profit_data', 'asset_data', 'liability_data']:
                        if col not in report['financial_data_fields']:
                            report['financial_data_fields'].append(col)
                    else:
                        if col not in report['governance_data_fields']:
                            report['governance_data_fields'].append(col)
                    report['data_types'][col] = str(df[col].dtype)
    
    def _check_eligibility_requirements(self, df, report):
        """Check ICDR eligibility requirements with weighted scoring"""
        report['eligibility_status'] = {}
        eligibility_rules = self.icdr_rules['eligibility_requirements']
        score = 0
        total_checks = 0
        
        # Track record check (Critical - Weight: 25%)
        profit_fields = ['net_profit_y1', 'net_profit_y2', 'net_profit_y3', 'net_profit']
        has_profit_data = any(field in df.columns for field in profit_fields)
        if has_profit_data:
            profit_col = next((col for col in df.columns if any(field in col for field in profit_fields)), None)
            if profit_col:
                profits = df[profit_col].dropna()
                positive_years = len([p for p in profits if p > 0])
                if positive_years >= 3:
                    report['eligibility_status']['track_record'] = 'Compliant'
                    score += 25
                else:
                    report['eligibility_status']['track_record'] = 'Non-Compliant'
                    report['compliance_issues'].append('ICDR-R1(1): Insufficient profitable years (need 3+ years)')
                    report['rule_violations'].append({
                        'rule': 'ICDR-R1(1)',
                        'description': 'Track record of profitability not met',
                        'severity': 'critical',
                        'weight': 25
                    })
        else:
            report['eligibility_status']['track_record'] = 'Data Missing'
            report['required_fields_missing'].extend(['net_profit_y1', 'net_profit_y2', 'net_profit_y3'])
        total_checks += 25
        
        # Net worth check (Critical - Weight: 20%)
        net_worth_fields = ['net_worth', 'net_worth_y1', 'net_worth_y2', 'net_worth_y3']
        has_net_worth = any(field in df.columns for field in net_worth_fields)
        if has_net_worth:
            nw_col = next((col for col in df.columns if any(field in col for field in net_worth_fields)), None)
            if nw_col:
                net_worths = df[nw_col].dropna()
                if all(nw > 0 for nw in net_worths):
                    report['eligibility_status']['net_worth'] = 'Compliant'
                    score += 20
                else:
                    report['eligibility_status']['net_worth'] = 'Non-Compliant'
                    report['compliance_issues'].append('ICDR-R1(2): Negative net worth detected')
                    report['rule_violations'].append({
                        'rule': 'ICDR-R1(2)',
                        'description': 'Net worth not positive in all years',
                        'severity': 'critical',
                        'weight': 20
                    })
        else:
            report['eligibility_status']['net_worth'] = 'Data Missing'
        total_checks += 20
        
        # Net tangible assets (High - Weight: 15%)
        nta_fields = ['tangible_assets', 'net_tangible_assets', 'total_assets']
        has_nta = any(field in df.columns for field in nta_fields)
        if has_nta:
            nta_col = next((col for col in df.columns if any(field in col for field in nta_fields)), None)
            if nta_col:
                nta_value = df[nta_col].iloc[0] if len(df) > 0 else 0
                if nta_value >= 30000000:  # 3 crore
                    report['eligibility_status']['net_tangible_assets'] = 'Compliant'
                    score += 15
                else:
                    report['eligibility_status']['net_tangible_assets'] = 'Non-Compliant'
                    report['compliance_issues'].append('ICDR-R1(3): Net tangible assets below Rs. 3 crore')
                    report['rule_violations'].append({
                        'rule': 'ICDR-R1(3)',
                        'description': 'Net tangible assets below threshold',
                        'severity': 'high',
                        'weight': 15
                    })
        else:
            report['eligibility_status']['net_tangible_assets'] = 'Data Missing'
        total_checks += 15
        
        # Minimum issue size (High - Weight: 15%)
        issue_fields = ['issue_size', 'public_issue_amount', 'issue_amount']
        has_issue = any(field in df.columns for field in issue_fields)
        if has_issue:
            issue_col = next((col for col in df.columns if any(field in col for field in issue_fields)), None)
            if issue_col:
                issue_value = df[issue_col].iloc[0] if len(df) > 0 else 0
                if issue_value >= 100000000:  # 10 crore
                    report['eligibility_status']['minimum_issue_size'] = 'Compliant'
                    score += 15
                else:
                    report['eligibility_status']['minimum_issue_size'] = 'Non-Compliant'
                    report['compliance_issues'].append('ICDR-R2: Issue size below Rs. 10 crore minimum')
        else:
            report['eligibility_status']['minimum_issue_size'] = 'Data Missing'
        total_checks += 15
        
        # Minimum issued capital (High - Weight: 15%)
        capital_fields = ['issued_capital', 'share_capital', 'equity_capital']
        has_capital = any(field in df.columns for field in capital_fields)
        if has_capital:
            cap_col = next((col for col in df.columns if any(field in col for field in capital_fields)), None)
            if cap_col:
                cap_value = df[cap_col].iloc[0] if len(df) > 0 else 0
                if cap_value >= 100000000:  # 10 crore for mainboard
                    report['eligibility_status']['minimum_issued_capital'] = 'Compliant'
                    score += 15
                else:
                    report['eligibility_status']['minimum_issued_capital'] = 'Non-Compliant'
                    report['compliance_issues'].append('ICDR-R3: Issued capital below Rs. 10 crore')
        else:
            report['eligibility_status']['minimum_issued_capital'] = 'Data Missing'
        total_checks += 15
        
        report['category_scores']['eligibility_requirements'] = round((score / total_checks) * 100, 2) if total_checks > 0 else 0
    
    def _check_financial_disclosures(self, df, report):
        """Check financial disclosure requirements"""
        report['financial_disclosures'] = {}
        disclosure_rules = self.icdr_rules['financial_disclosures']
        score = 0
        total_items = 0
        
        # Balance sheet disclosure (Critical)
        bs_fields = ['total_assets', 'total_liabilities', 'shareholders_equity', 'current_assets', 'current_liabilities']
        bs_found = sum(1 for field in bs_fields if field in df.columns)
        if bs_found >= 3:
            report['financial_disclosures']['balance_sheet'] = 'Compliant'
            score += 20
        elif bs_found > 0:
            report['financial_disclosures']['balance_sheet'] = 'Partial'
            score += 10
            report['compliance_issues'].append('ICDR-SCH-I: Incomplete balance sheet disclosure')
        else:
            report['financial_disclosures']['balance_sheet'] = 'Missing'
            report['compliance_issues'].append('ICDR-SCH-I: Balance sheet data not disclosed')
            report['rule_violations'].append({
                'rule': 'ICDR-SCH-I',
                'description': 'Balance sheet disclosure missing',
                'severity': 'critical',
                'weight': 20
            })
        total_items += 20
        
        # P&L disclosure (Critical)
        pl_fields = ['total_revenue', 'total_expenses', 'net_profit', 'eps', 'operating_profit']
        pl_found = sum(1 for field in pl_fields if field in df.columns)
        if pl_found >= 3:
            report['financial_disclosures']['profit_loss'] = 'Compliant'
            score += 20
        elif pl_found > 0:
            report['financial_disclosures']['profit_loss'] = 'Partial'
            score += 10
            report['compliance_issues'].append('ICDR-SCH-II: Incomplete P&L disclosure')
        else:
            report['financial_disclosures']['profit_loss'] = 'Missing'
            report['compliance_issues'].append('ICDR-SCH-II: P&L data not disclosed')
            report['rule_violations'].append({
                'rule': 'ICDR-SCH-II',
                'description': 'Profit & Loss disclosure missing',
                'severity': 'critical',
                'weight': 20
            })
        total_items += 20
        
        # Cash flow disclosure (High)
        cf_fields = ['operating_cash_flow', 'investing_cash_flow', 'financing_cash_flow', 'cash_flow']
        cf_found = sum(1 for field in cf_fields if field in df.columns)
        if cf_found >= 2:
            report['financial_disclosures']['cash_flow'] = 'Compliant'
            score += 15
        elif cf_found > 0:
            report['financial_disclosures']['cash_flow'] = 'Partial'
            score += 7
        else:
            report['financial_disclosures']['cash_flow'] = 'Missing'
            report['compliance_issues'].append('ICDR-SCH-III: Cash flow statement not disclosed')
        total_items += 15
        
        # Financial ratios (High)
        ratio_fields = ['pe_ratio', 'debt_equity_ratio', 'current_ratio', 'roe', 'ronw', 'eps']
        ratios_found = sum(1 for field in ratio_fields if field in df.columns)
        if ratios_found >= 3:
            report['financial_disclosures']['financial_ratios'] = 'Compliant'
            score += 15
        elif ratios_found > 0:
            report['financial_disclosures']['financial_ratios'] = 'Partial'
            score += 7
        else:
            report['financial_disclosures']['financial_ratios'] = 'Missing'
            report['compliance_issues'].append('ICDR-SCH-IV: Financial ratios not disclosed')
        total_items += 15
        
        # Related party transactions (High)
        rpt_fields = ['related_party_transactions', 'rpt_amount', 'rpt_nature']
        rpt_found = sum(1 for field in rpt_fields if field in df.columns)
        if rpt_found >= 1:
            report['financial_disclosures']['related_party_transactions'] = 'Compliant'
            score += 15
        else:
            report['financial_disclosures']['related_party_transactions'] = 'Missing'
            report['compliance_issues'].append('ICDR-SCH-VI: Related party transactions not disclosed')
        total_items += 15
        
        # Contingent liabilities (High)
        cl_fields = ['contingent_liabilities', 'guarantees_given', 'claims_against_company']
        cl_found = sum(1 for field in cl_fields if field in df.columns)
        if cl_found >= 1:
            report['financial_disclosures']['contingent_liabilities'] = 'Compliant'
            score += 15
        else:
            report['financial_disclosures']['contingent_liabilities'] = 'Missing'
            report['compliance_issues'].append('ICDR-SCH-V: Contingent liabilities not disclosed')
        total_items += 15
        
        report['category_scores']['financial_disclosures'] = round((score / total_items) * 100, 2) if total_items > 0 else 0
    
    def _check_capital_structure(self, df, report):
        """Check capital structure requirements"""
        report['capital_structure'] = {}
        score = 0
        total_items = 0
        
        # Promoter contribution (Critical - Weight: 30%)
        promoter_fields = ['promoter_shares', 'promoter_contribution_pct', 'promoter_holding']
        has_promoter = any(field in df.columns for field in promoter_fields)
        if has_promoter:
            promo_col = next((col for col in df.columns if any(field in col for field in promoter_fields)), None)
            if promo_col:
                promo_pct = df[promo_col].iloc[0] if len(df) > 0 else 0
                if promo_pct >= 20:
                    report['capital_structure']['promoter_contribution'] = 'Compliant'
                    score += 30
                else:
                    report['capital_structure']['promoter_contribution'] = 'Non-Compliant'
                    report['compliance_issues'].append(f'ICDR-R4(1): Promoter contribution {promo_pct}% below 20% minimum')
                    report['rule_violations'].append({
                        'rule': 'ICDR-R4(1)',
                        'description': 'Promoter contribution below 20%',
                        'severity': 'critical',
                        'weight': 30
                    })
        else:
            report['capital_structure']['promoter_contribution'] = 'Data Missing'
        total_items += 30
        
        # Promoter lock-in (High - Weight: 20%)
        lockin_fields = ['lock_in_period', 'locked_shares', 'lock_in_agreement']
        has_lockin = any(field in df.columns for field in lockin_fields)
        if has_lockin:
            lockin_col = next((col for col in df.columns if any(field in col for field in lockin_fields)), None)
            if lockin_col:
                lockin_value = df[lockin_col].iloc[0] if len(df) > 0 else 0
                if lockin_value >= 3:
                    report['capital_structure']['promoter_lock_in'] = 'Compliant'
                    score += 20
                else:
                    report['capital_structure']['promoter_lock_in'] = 'Non-Compliant'
                    report['compliance_issues'].append('ICDR-R4(2): Lock-in period below 3 years')
        else:
            report['capital_structure']['promoter_lock_in'] = 'Data Missing'
        total_items += 20
        
        # Minimum public shareholding (Critical - Weight: 30%)
        mps_fields = ['public_shares', 'public_shareholding_pct', 'public_holding']
        has_mps = any(field in df.columns for field in mps_fields)
        if has_mps:
            mps_col = next((col for col in df.columns if any(field in col for field in mps_fields)), None)
            if mps_col:
                mps_pct = df[mps_col].iloc[0] if len(df) > 0 else 0
                if mps_pct >= 25:
                    report['capital_structure']['minimum_public_shareholding'] = 'Compliant'
                    score += 30
                else:
                    report['capital_structure']['minimum_public_shareholding'] = 'Non-Compliant'
                    report['compliance_issues'].append(f'ICDR-R5: Public shareholding {mps_pct}% below 25% minimum')
                    report['rule_violations'].append({
                        'rule': 'ICDR-R5',
                        'description': 'Minimum public shareholding not met',
                        'severity': 'critical',
                        'weight': 30,
                        'max_penalty': 'Daily penalty + promoter disqualification'
                    })
        else:
            report['capital_structure']['minimum_public_shareholding'] = 'Data Missing'
        total_items += 30
        
        # Application amount (Medium - Weight: 20%)
        app_fields = ['lot_size', 'application_amount', 'face_value']
        has_app = any(field in df.columns for field in app_fields)
        if has_app:
            report['capital_structure']['share_application'] = 'Documented'
            score += 20
        else:
            report['capital_structure']['share_application'] = 'Data Missing'
        total_items += 20
        
        report['category_scores']['capital_structure'] = round((score / total_items) * 100, 2) if total_items > 0 else 0
    
    def _check_board_composition(self, df, report):
        """Check LODR board composition requirements"""
        report['governance_compliance'] = {}
        score = 0
        total_items = 0
        
        # Board size and composition (Critical)
        board_fields = ['board_size', 'total_directors']
        has_board = any(field in df.columns for field in board_fields)
        if has_board:
            board_col = next((col for col in df.columns if any(field in col for field in board_fields)), None)
            if board_col:
                board_size = df[board_col].iloc[0] if len(df) > 0 else 0
                if board_size >= 3:
                    report['governance_compliance']['board_size'] = 'Compliant'
                    score += 15
                else:
                    report['governance_compliance']['board_size'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R13(1): Board size below minimum requirement')
        total_items += 15
        
        # Non-executive directors (Critical)
        ne_fields = ['non_executive_directors', 'non_executive_count']
        has_ne = any(field in df.columns for field in ne_fields)
        exec_fields = ['executive_directors', 'executive_count']
        has_exec = any(field in df.columns for field in exec_fields)
        
        if has_ne and has_board:
            ne_col = next((col for col in df.columns if any(field in col for field in ne_fields)), None)
            board_col = next((col for col in df.columns if any(field in col for field in board_fields)), None)
            if ne_col and board_col:
                ne_count = df[ne_col].iloc[0] if len(df) > 0 else 0
                board_size = df[board_col].iloc[0] if len(df) > 0 else 1
                ne_pct = (ne_count / board_size) * 100 if board_size > 0 else 0
                if ne_pct >= 50:
                    report['governance_compliance']['non_executive_directors'] = 'Compliant'
                    score += 20
                else:
                    report['governance_compliance']['non_executive_directors'] = 'Non-Compliant'
                    report['compliance_issues'].append(f'LODR-R13(1): Non-executive directors {ne_pct:.1f}% below 50%')
        total_items += 20
        
        # Independent directors (Critical)
        ind_fields = ['independent_directors', 'independent_count']
        has_ind = any(field in df.columns for field in ind_fields)
        chairman_fields = ['chairman_type', 'chairman_executive']
        has_chairman = any(field in df.columns for field in chairman_fields)
        
        if has_ind and has_board:
            ind_col = next((col for col in df.columns if any(field in col for field in ind_fields)), None)
            board_col = next((col for col in df.columns if any(field in col for field in board_fields)), None)
            if ind_col and board_col:
                ind_count = df[ind_col].iloc[0] if len(df) > 0 else 0
                board_size = df[board_col].iloc[0] if len(df) > 0 else 1
                ind_pct = (ind_count / board_size) * 100 if board_size > 0 else 0
                
                # Check if executive chairman
                is_exec_chairman = False
                if has_chairman:
                    chair_col = next((col for col in df.columns if any(field in col for field in chairman_fields)), None)
                    if chair_col:
                        chair_val = df[chair_col].iloc[0] if len(df) > 0 else ''
                        is_exec_chairman = 'executive' in str(chair_val).lower()
                
                required_pct = 50 if is_exec_chairman else 33
                if ind_pct >= required_pct:
                    report['governance_compliance']['independent_directors'] = 'Compliant'
                    score += 25
                else:
                    report['governance_compliance']['independent_directors'] = 'Non-Compliant'
                    report['compliance_issues'].append(f'LODR-R13(2): Independent directors {ind_pct:.1f}% below {required_pct}%')
                    report['rule_violations'].append({
                        'rule': 'LODR-R13(2)',
                        'description': 'Independent director requirement not met',
                        'severity': 'critical',
                        'weight': 25
                    })
        total_items += 25
        
        # Women director (Critical)
        women_fields = ['women_directors', 'women_director_count', 'woman_director', 'women_director']
        has_women = any(field in df.columns for field in women_fields)
        if has_women:
            women_col = next((col for col in df.columns if any(field in col for field in women_fields)), None)
            if women_col:
                print(f"DEBUG Women Director: checking column {women_col}")
                print(f"DEBUG Women Director: unique values: {df[women_col].unique()}")
                print(f"DEBUG Women Director: all values: {df[women_col].tolist()}")

                # Check if any company has at least 1 woman director
                women_counts = pd.to_numeric(df[women_col], errors='coerce').fillna(0)
                has_woman_director = (women_counts >= 1).any()

                print(f"DEBUG Women Director: numeric counts: {women_counts.tolist()}")
                print(f"DEBUG Women Director: has_woman_director: {has_woman_director}")

                if has_woman_director:
                    report['governance_compliance']['women_director'] = 'Compliant'
                    score += 20
                else:
                    report['governance_compliance']['women_director'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R13(3): No woman director on board')
                    report['rule_violations'].append({
                        'rule': 'LODR-R13(3)',
                        'description': 'Woman director not appointed',
                        'severity': 'critical',
                        'weight': 20
                    })
        else:
            report['governance_compliance']['women_director'] = 'Data Missing'
        total_items += 20
        
        # Separate Chairman and CEO (Medium)
        sep_fields = ['positions_separated', 'chairman_ceo_separate']
        has_sep = any(field in df.columns for field in sep_fields)
        if has_sep:
            sep_col = next((col for col in df.columns if any(field in col for field in sep_fields)), None)
            if sep_col:
                is_separated = df[sep_col].iloc[0] if len(df) > 0 else False
                if is_separated or is_separated == True or str(is_separated).lower() == 'true':
                    report['governance_compliance']['separate_chairman_ceo'] = 'Compliant'
                    score += 20
                else:
                    report['governance_compliance']['separate_chairman_ceo'] = 'Recommended'
                    report['recommendations'].append('LODR-R13(4): Consider separating Chairman and CEO positions')
        total_items += 20
        
        report['category_scores']['board_composition'] = round((score / total_items) * 100, 2) if total_items > 0 else 0
    
    def _check_board_committees(self, df, report):
        """Check LODR board committee requirements"""
        score = 0
        total_items = 0
        
        # Audit Committee (Critical)
        audit_fields = ['audit_committee_exists', 'audit_committee_members', 'audit_committee']
        has_audit = any(field in df.columns for field in audit_fields)
        if has_audit:
            audit_col = next((col for col in df.columns if any(field in col for field in audit_fields)), None)
            if audit_col:
                audit_val = df[audit_col].iloc[0] if len(df) > 0 else False
                if audit_val == True or str(audit_val).lower() == 'true':
                    report['governance_compliance']['audit_committee'] = 'Compliant'
                    score += 25
                else:
                    report['governance_compliance']['audit_committee'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R18: Audit committee not constituted')
                    report['rule_violations'].append({
                        'rule': 'LODR-R18',
                        'description': 'Audit committee not constituted',
                        'severity': 'critical',
                        'weight': 25
                    })
        else:
            report['governance_compliance']['audit_committee'] = 'Data Missing'
        total_items += 25
        
        # Nomination & Remuneration Committee (High)
        nrc_fields = ['nrc_exists', 'nomination_remuneration_committee']
        has_nrc = any(field in df.columns for field in nrc_fields)
        if has_nrc:
            nrc_col = next((col for col in df.columns if any(field in col for field in nrc_fields)), None)
            if nrc_col:
                nrc_val = df[nrc_col].iloc[0] if len(df) > 0 else False
                if nrc_val == True or str(nrc_val).lower() == 'true':
                    report['governance_compliance']['nrc_committee'] = 'Compliant'
                    score += 20
                else:
                    report['governance_compliance']['nrc_committee'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R19: NRC not constituted')
        total_items += 20
        
        # Stakeholder Relationship Committee (High)
        src_fields = ['src_exists', 'stakeholder_relationship_committee']
        has_src = any(field in df.columns for field in src_fields)
        if has_src:
            src_col = next((col for col in df.columns if any(field in col for field in src_fields)), None)
            if src_col:
                src_val = df[src_col].iloc[0] if len(df) > 0 else False
                if src_val == True or str(src_val).lower() == 'true':
                    report['governance_compliance']['src_committee'] = 'Compliant'
                    score += 20
                else:
                    report['governance_compliance']['src_committee'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R20: Stakeholder committee not constituted')
        total_items += 20
        
        # Risk Management Committee (High - conditional)
        rmc_fields = ['rmc_exists', 'risk_management_committee']
        turnover_fields = ['annual_turnover', 'turnover', 'total_revenue']
        has_rmc = any(field in df.columns for field in rmc_fields)
        has_turnover = any(field in df.columns for field in turnover_fields)
        
        if has_turnover:
            turn_col = next((col for col in df.columns if any(field in col for field in turnover_fields)), None)
            if turn_col:
                turnover = df[turn_col].iloc[0] if len(df) > 0 else 0
                if turnover > 1000000000:  # 100 crore
                    if has_rmc:
                        rmc_col = next((col for col in df.columns if any(field in col for field in rmc_fields)), None)
                        if rmc_col:
                            rmc_val = df[rmc_col].iloc[0] if len(df) > 0 else False
                            if rmc_val == True or str(rmc_val).lower() == 'true':
                                report['governance_compliance']['rmc_committee'] = 'Compliant'
                                score += 20
                            else:
                                report['governance_compliance']['rmc_committee'] = 'Non-Compliant'
                                report['compliance_issues'].append('LODR-R21: RMC required for turnover > Rs. 100 crore')
                    else:
                        report['governance_compliance']['rmc_committee'] = 'Required but Missing'
                        report['compliance_issues'].append('LODR-R21: RMC required for turnover > Rs. 100 crore')
                else:
                    report['governance_compliance']['rmc_committee'] = 'Not Required'
                    score += 20
        total_items += 20
        
        # CSR Committee (conditional)
        csr_fields = ['csr_committee_exists', 'csr_committee']
        has_csr = any(field in df.columns for field in csr_fields)
        if has_csr:
            csr_col = next((col for col in df.columns if any(field in col for field in csr_fields)), None)
            if csr_col:
                csr_val = df[csr_col].iloc[0] if len(df) > 0 else False
                if csr_val == True or str(csr_val).lower() == 'true':
                    report['governance_compliance']['csr_committee'] = 'Compliant'
                    score += 15
                else:
                    report['governance_compliance']['csr_committee'] = 'Check Applicability'
        total_items += 15
        
        report['category_scores']['board_committees'] = round((score / total_items) * 100, 2) if total_items > 0 else 0
    
    def _check_disclosure_requirements(self, df, report):
        """Check LODR disclosure requirements"""
        score = 0
        total_items = 0
        
        # Quarterly results
        qr_fields = ['quarterly_results_filed', 'quarterly_filing']
        has_qr = any(field in df.columns for field in qr_fields)
        if has_qr:
            qr_col = next((col for col in df.columns if any(field in col for field in qr_fields)), None)
            if qr_col:
                qr_val = df[qr_col].iloc[0] if len(df) > 0 else False
                if qr_val == True or str(qr_val).lower() == 'true':
                    report['governance_compliance']['quarterly_results'] = 'Compliant'
                    score += 25
                else:
                    report['governance_compliance']['quarterly_results'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R33: Quarterly results not filed')
        total_items += 25
        
        # Shareholding pattern
        sh_fields = ['shareholding_pattern_filed', 'shareholding_disclosure']
        has_sh = any(field in df.columns for field in sh_fields)
        if has_sh:
            sh_col = next((col for col in df.columns if any(field in col for field in sh_fields)), None)
            if sh_col:
                sh_val = df[sh_col].iloc[0] if len(df) > 0 else False
                if sh_val == True or str(sh_val).lower() == 'true':
                    report['governance_compliance']['shareholding_pattern'] = 'Compliant'
                    score += 25
                else:
                    report['governance_compliance']['shareholding_pattern'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R31: Shareholding pattern not disclosed')
        total_items += 25
        
        # Corporate governance report
        cg_fields = ['cg_report_filed', 'corporate_governance_report']
        has_cg = any(field in df.columns for field in cg_fields)
        if has_cg:
            cg_col = next((col for col in df.columns if any(field in col for field in cg_fields)), None)
            if cg_col:
                cg_val = df[cg_col].iloc[0] if len(df) > 0 else False
                if cg_val == True or str(cg_val).lower() == 'true':
                    report['governance_compliance']['cg_report'] = 'Compliant'
                    score += 25
                else:
                    report['governance_compliance']['cg_report'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R27: Corporate governance report not filed')
        total_items += 25
        
        # Annual report
        ar_fields = ['annual_report_filed', 'annual_report']
        has_ar = any(field in df.columns for field in ar_fields)
        if has_ar:
            ar_col = next((col for col in df.columns if any(field in col for field in ar_fields)), None)
            if ar_col:
                ar_val = df[ar_col].iloc[0] if len(df) > 0 else False
                if ar_val == True or str(ar_val).lower() == 'true':
                    report['governance_compliance']['annual_report'] = 'Compliant'
                    score += 25
                else:
                    report['governance_compliance']['annual_report'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R34: Annual report not filed')
        total_items += 25
        
        report['category_scores']['disclosure_requirements'] = round((score / total_items) * 100, 2) if total_items > 0 else 0
    
    def _check_audit_requirements(self, df, report):
        """Check audit requirements"""
        report['audit_compliance'] = {}
        score = 0
        total_items = 0
        
        # Statutory audit (Critical)
        sa_fields = ['statutory_audit_completed', 'statutory_audit']
        has_sa = any(field in df.columns for field in sa_fields)
        if has_sa:
            sa_col = next((col for col in df.columns if any(field in col for field in sa_fields)), None)
            if sa_col:
                sa_val = df[sa_col].iloc[0] if len(df) > 0 else False
                if sa_val == True or str(sa_val).lower() == 'true':
                    report['audit_compliance']['statutory_audit'] = 'Compliant'
                    score += 30
                else:
                    report['audit_compliance']['statutory_audit'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R33(3): Statutory audit not completed')
                    report['rule_violations'].append({
                        'rule': 'LODR-R33(3)',
                        'description': 'Statutory audit not completed',
                        'severity': 'critical',
                        'weight': 30
                    })
        total_items += 30
        
        # Secretarial audit (High)
        sec_fields = ['secretarial_audit_completed', 'secretarial_audit']
        has_sec = any(field in df.columns for field in sec_fields)
        if has_sec:
            sec_col = next((col for col in df.columns if any(field in col for field in sec_fields)), None)
            if sec_col:
                sec_val = df[sec_col].iloc[0] if len(df) > 0 else False
                if sec_val == True or str(sec_val).lower() == 'true':
                    report['audit_compliance']['secretarial_audit'] = 'Compliant'
                    score += 25
                else:
                    report['audit_compliance']['secretarial_audit'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R24A: Secretarial audit not completed')
        total_items += 25
        
        # Internal audit (High)
        ia_fields = ['internal_audit_exists', 'internal_audit']
        has_ia = any(field in df.columns for field in ia_fields)
        if has_ia:
            ia_col = next((col for col in df.columns if any(field in col for field in ia_fields)), None)
            if ia_col:
                ia_val = df[ia_col].iloc[0] if len(df) > 0 else False
                if ia_val == True or str(ia_val).lower() == 'true':
                    report['audit_compliance']['internal_audit'] = 'Compliant'
                    score += 25
                else:
                    report['audit_compliance']['internal_audit'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R24: Internal audit not implemented')
        total_items += 25
        
        # Cost audit (Medium)
        ca_fields = ['cost_audit_completed', 'cost_audit']
        has_ca = any(field in df.columns for field in ca_fields)
        if has_ca:
            ca_col = next((col for col in df.columns if any(field in col for field in ca_fields)), None)
            if ca_col:
                ca_val = df[ca_col].iloc[0] if len(df) > 0 else False
                if ca_val == True or str(ca_val).lower() == 'true':
                    report['audit_compliance']['cost_audit'] = 'Compliant'
                    score += 20
                else:
                    report['audit_compliance']['cost_audit'] = 'Check Applicability'
        total_items += 20
        
        report['category_scores']['audit_requirements'] = round((score / total_items) * 100, 2) if total_items > 0 else 0
    
    def _check_legal_requirements(self, df, report):
        """Check legal and regulatory requirements"""
        report['legal_compliance'] = {}
        score = 0
        total_items = 0
        
        # Litigation disclosure (Critical)
        lit_fields = ['litigation_disclosed', 'outstanding_litigation', 'litigation']
        has_lit = any(field in df.columns for field in lit_fields)
        if has_lit:
            lit_col = next((col for col in df.columns if any(field in col for field in lit_fields)), None)
            if lit_col:
                lit_val = df[lit_col].iloc[0] if len(df) > 0 else False
                if lit_val == True or str(lit_val).lower() == 'true' or lit_val == 'Yes':
                    report['legal_compliance']['litigation_disclosure'] = 'Compliant'
                    score += 25
                else:
                    report['legal_compliance']['litigation_disclosure'] = 'Non-Compliant'
                    report['compliance_issues'].append('ICDR-SCH-VII: Litigation not properly disclosed')
        total_items += 25
        
        # Regulatory actions (Critical)
        reg_fields = ['regulatory_actions_disclosed', 'sebi_actions', 'regulatory_actions']
        has_reg = any(field in df.columns for field in reg_fields)
        if has_reg:
            reg_col = next((col for col in df.columns if any(field in col for field in reg_fields)), None)
            if reg_col:
                reg_val = df[reg_col].iloc[0] if len(df) > 0 else False
                if reg_val == True or str(reg_val).lower() == 'true' or reg_val == 'None':
                    report['legal_compliance']['regulatory_actions'] = 'Compliant'
                    score += 25
                else:
                    report['legal_compliance']['regulatory_actions'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R32: Regulatory actions not disclosed')
        total_items += 25
        
        # Statutory dues (High)
        dues_fields = ['statutory_dues_paid', 'outstanding_dues', 'statutory_dues']
        has_dues = any(field in df.columns for field in dues_fields)
        if has_dues:
            dues_col = next((col for col in df.columns if any(field in col for field in dues_fields)), None)
            if dues_col:
                dues_val = df[dues_col].iloc[0] if len(df) > 0 else False
                if dues_val == True or str(dues_val).lower() == 'true':
                    report['legal_compliance']['statutory_dues'] = 'Compliant'
                    score += 25
                else:
                    report['legal_compliance']['statutory_dues'] = 'Non-Compliant'
                    report['compliance_issues'].append('ICDR-SCH-VIII: Statutory dues not paid')
        total_items += 25
        
        # ROC filings (High)
        roc_fields = ['roc_filings_updated', 'aoc4_filed', 'mgt7_filed']
        has_roc = any(field in df.columns for field in roc_fields)
        if has_roc:
            roc_col = next((col for col in df.columns if any(field in col for field in roc_fields)), None)
            if roc_col:
                roc_val = df[roc_col].iloc[0] if len(df) > 0 else False
                if roc_val == True or str(roc_val).lower() == 'true':
                    report['legal_compliance']['roc_filings'] = 'Compliant'
                    score += 25
                else:
                    report['legal_compliance']['roc_filings'] = 'Non-Compliant'
                    report['compliance_issues'].append('LODR-R34(2): ROC filings not updated')
        total_items += 25
        
        report['category_scores']['legal_requirements'] = round((score / total_items) * 100, 2) if total_items > 0 else 0
    
    def _check_use_of_proceeds(self, df, report):
        """Check ICDR use of proceeds requirements"""
        report['use_of_proceeds'] = {}
        score = 0
        total_items = 0
        
        # Proceeds disclosure (Critical)
        proceeds_fields = ['issue_proceeds', 'proceeds_utilization', 'proceeds_percentage', 'use_of_proceeds']
        has_proceeds = any(field in df.columns for field in proceeds_fields)
        if has_proceeds:
            proceeds_col = next((col for col in df.columns if any(field in col for field in proceeds_fields)), None)
            if proceeds_col:
                proceeds_val = df[proceeds_col].iloc[0] if len(df) > 0 else None
                if proceeds_val is not None and proceeds_val != '':
                    report['use_of_proceeds']['proceeds_disclosure'] = 'Compliant'
                    score += 50
                else:
                    report['use_of_proceeds']['proceeds_disclosure'] = 'Non-Compliant'
                    report['compliance_issues'].append('ICDR-R7: Use of proceeds not properly disclosed')
                    report['rule_violations'].append({
                        'rule': 'ICDR-R7',
                        'description': 'Use of proceeds disclosure missing',
                        'severity': 'critical',
                        'weight': 50
                    })
        else:
            report['use_of_proceeds']['proceeds_disclosure'] = 'Data Missing'
            report['compliance_issues'].append('ICDR-R7: Use of proceeds data not provided')
        total_items += 50
        
        # Monitoring agency (High - conditional on proceeds > 100 crore)
        monitoring_fields = ['monitoring_agency', 'monitoring_agreement', 'monitoring_agency_appointed']
        has_monitoring = any(field in df.columns for field in monitoring_fields)
        issue_amount_fields = ['issue_size', 'proceeds_amount', 'issue_proceeds', 'public_issue_amount']
        has_issue_amount = any(field in df.columns for field in issue_amount_fields)
        
        if has_issue_amount:
            issue_col = next((col for col in df.columns if any(field in col for field in issue_amount_fields)), None)
            if issue_col:
                issue_amount = df[issue_col].iloc[0] if len(df) > 0 else 0
                if issue_amount > 1000000000:  # 100 crore
                    if has_monitoring:
                        mon_col = next((col for col in df.columns if any(field in col for field in monitoring_fields)), None)
                        if mon_col:
                            mon_val = df[mon_col].iloc[0] if len(df) > 0 else False
                            if mon_val == True or str(mon_val).lower() == 'true' or mon_val != '':
                                report['use_of_proceeds']['monitoring_agency'] = 'Compliant'
                                score += 50
                            else:
                                report['use_of_proceeds']['monitoring_agency'] = 'Non-Compliant'
                                report['compliance_issues'].append('ICDR-R8: Monitoring agency required for proceeds > Rs. 100 crore')
                                report['rule_violations'].append({
                                    'rule': 'ICDR-R8',
                                    'description': 'Monitoring agency not appointed for large issue',
                                    'severity': 'high',
                                    'weight': 50
                                })
                    else:
                        report['use_of_proceeds']['monitoring_agency'] = 'Required but Missing'
                        report['compliance_issues'].append('ICDR-R8: Monitoring agency required for proceeds > Rs. 100 crore')
                else:
                    report['use_of_proceeds']['monitoring_agency'] = 'Not Required'
                    score += 50
        else:
            report['use_of_proceeds']['monitoring_agency'] = 'Data Missing'
        total_items += 50
        
        report['category_scores']['use_of_proceeds'] = round((score / total_items) * 100, 2) if total_items > 0 else 0
    
    def _check_material_documents(self, df, report):
        """Check material document requirements"""
        report['material_documents'] = {}
        score = 0
        total_items = 0
        
        # Constitutional documents (High)
        const_fields = ['moa_available', 'aoa_available', 'memorandum_articles']
        has_const = any(field in df.columns for field in const_fields)
        if has_const:
            const_col = next((col for col in df.columns if any(field in col for field in const_fields)), None)
            if const_col:
                const_val = df[const_col].iloc[0] if len(df) > 0 else False
                if const_val == True or str(const_val).lower() == 'true' or const_val == 'Yes':
                    report['material_documents']['constitutional_documents'] = 'Compliant'
                    score += 25
                else:
                    report['material_documents']['constitutional_documents'] = 'Non-Compliant'
                    report['compliance_issues'].append('ICDR-DOC-1: Constitutional documents (MOA/AOA) not available')
        else:
            report['material_documents']['constitutional_documents'] = 'Data Missing'
        total_items += 25
        
        # Material contracts (High)
        contract_fields = ['material_contracts_disclosed', 'sha_disclosed', 'jv_agreements', 'material_contracts']
        has_contracts = any(field in df.columns for field in contract_fields)
        if has_contracts:
            contract_col = next((col for col in df.columns if any(field in col for field in contract_fields)), None)
            if contract_col:
                contract_val = df[contract_col].iloc[0] if len(df) > 0 else False
                if contract_val == True or str(contract_val).lower() == 'true' or contract_val == 'Yes':
                    report['material_documents']['material_contracts'] = 'Compliant'
                    score += 25
                else:
                    report['material_documents']['material_contracts'] = 'Non-Compliant'
                    report['compliance_issues'].append('ICDR-DOC-2: Material contracts not disclosed')
        else:
            report['material_documents']['material_contracts'] = 'Data Missing'
        total_items += 25
        
        # Property documents (Medium)
        property_fields = ['title_deeds_available', 'lease_agreements', 'property_encumbrances', 'property_documents']
        has_property = any(field in df.columns for field in property_fields)
        if has_property:
            property_col = next((col for col in df.columns if any(field in col for field in property_fields)), None)
            if property_col:
                property_val = df[property_col].iloc[0] if len(df) > 0 else False
                if property_val == True or str(property_val).lower() == 'true' or property_val == 'Yes':
                    report['material_documents']['property_documents'] = 'Compliant'
                    score += 25
                else:
                    report['material_documents']['property_documents'] = 'Partial'
                    report['compliance_issues'].append('ICDR-DOC-3: Property documents incomplete')
        else:
            report['material_documents']['property_documents'] = 'Data Missing'
        total_items += 25
        
        # IP rights (Medium)
        ip_fields = ['trademarks_registered', 'patents_held', 'copyrights_held', 'ip_rights']
        has_ip = any(field in df.columns for field in ip_fields)
        if has_ip:
            ip_col = next((col for col in df.columns if any(field in col for field in ip_fields)), None)
            if ip_col:
                ip_val = df[ip_col].iloc[0] if len(df) > 0 else False
                if ip_val == True or str(ip_val).lower() == 'true' or ip_val == 'Yes':
                    report['material_documents']['ip_rights'] = 'Compliant'
                    score += 25
                else:
                    report['material_documents']['ip_rights'] = 'Partial'
                    report['recommendations'].append('ICDR-DOC-4: Consider disclosing IP rights details')
        else:
            report['material_documents']['ip_rights'] = 'Data Missing'
        total_items += 25
        
        report['category_scores']['material_documents'] = round((score / total_items) * 100, 2) if total_items > 0 else 0
    
    def _calculate_category_scores(self, report):
        """Calculate scores for each category"""
        return report.get('category_scores', {})
    
    def _calculate_overall_score(self, report):
        """Calculate weighted overall score based on rule importance"""
        weights = self.weights
        total_score = 0
        total_weight = 0
        
        for category, weight in weights.items():
            if category in report.get('category_scores', {}):
                category_score = report['category_scores'][category]
                total_score += (category_score * weight / 100)
                total_weight += weight
        
        return round(total_score, 2) if total_weight > 0 else 0
    
    def _determine_risk_level(self, report):
        """Determine overall risk level"""
        score = report['overall_score']
        critical_violations = len([v for v in report.get('rule_violations', []) if v.get('severity') == 'critical'])
        
        if score >= 80 and critical_violations == 0:
            return 'Low'
        elif score >= 60 and critical_violations <= 2:
            return 'Medium'
        elif score >= 40:
            return 'High'
        else:
            return 'Critical'
    
    def _generate_recommendations(self, report):
        """Generate comprehensive recommendations"""
        recommendations = []
        
        # Based on violations
        for violation in report.get('rule_violations', []):
            rule = violation.get('rule', '')
            desc = violation.get('description', '')
            recommendations.append(f'{rule}: {desc}')
        
        # General SEBI compliance recommendations
        if report.get('category_scores', {}).get('eligibility_requirements', 0) < 70:
            recommendations.append('Review eligibility criteria for IPO readiness')
            recommendations.append('Ensure 3+ years of profitability track record')
        
        if report.get('category_scores', {}).get('financial_disclosures', 0) < 70:
            recommendations.append('Prepare comprehensive financial statements for 3-5 years')
            recommendations.append('Engage qualified auditors for financial statement audit')
        
        if report.get('category_scores', {}).get('board_composition', 0) < 70:
            recommendations.append('Appoint required number of independent directors')
            recommendations.append('Ensure at least one woman director on board')
            recommendations.append('Constitute all mandatory board committees')
        
        if report.get('category_scores', {}).get('audit_requirements', 0) < 70:
            recommendations.append('Complete statutory audit by qualified CA firm')
            recommendations.append('Appoint practicing company secretary for secretarial audit')
            recommendations.append('Establish internal audit function')
        
        recommendations.append('Prepare DRHP/RHP with all required disclosures')
        recommendations.append('Engage SEBI-registered merchant banker for due diligence')
        recommendations.append('Ensure all material contracts and litigation are disclosed')
        recommendations.append('Maintain proper corporate governance records')
        
        return recommendations
    
    def _identify_penalties(self, report):
        """Identify applicable penalties"""
        penalties = []
        
        for violation in report.get('rule_violations', []):
            if 'max_penalty' in violation:
                penalties.append({
                    'rule': violation['rule'],
                    'description': violation['description'],
                    'max_penalty': violation['max_penalty']
                })
        
        # Add standard penalties for critical violations
        critical_count = len([v for v in report.get('rule_violations', []) if v.get('severity') == 'critical'])
        if critical_count > 0:
            penalties.append({
                'rule': 'General',
                'description': f'{critical_count} critical violations identified',
                'max_penalty': 'Up to Rs. 1 crore per violation + Rs. 1 lakh/day'
            })
        
        return penalties
    
    def _add_flat_properties(self, report):
        """Add flat properties for frontend compatibility"""
        # Eligibility status
        report['ipo_readiness'] = report.get('eligibility_status', {}).get('track_record', 'Unknown')
        
        # Board composition
        report['board_compliance'] = report.get('governance_compliance', {}).get('board_size', 'Unknown')
        report['independent_directors_status'] = report.get('governance_compliance', {}).get('independent_directors', 'Unknown')
        report['women_director_status'] = report.get('governance_compliance', {}).get('women_director', 'Unknown')
        
        # Committees
        report['audit_committee_status'] = report.get('governance_compliance', {}).get('audit_committee', 'Unknown')
        report['nrc_status'] = report.get('governance_compliance', {}).get('nrc_committee', 'Unknown')
        
        # Audit
        report['statutory_audit_status'] = report.get('audit_compliance', {}).get('statutory_audit', 'Unknown')
        report['secretarial_audit_status'] = report.get('audit_compliance', {}).get('secretarial_audit', 'Unknown')
        
        # Capital structure
        report['promoter_contribution_status'] = report.get('capital_structure', {}).get('promoter_contribution', 'Unknown')
        report['public_shareholding_status'] = report.get('capital_structure', {}).get('minimum_public_shareholding', 'Unknown')


sebi_checker = SEBIComplianceChecker()


# Helper function to get or create session
def get_or_create_session():
    """Get existing session from cookie or create new one"""
    session_id = request.cookies.get('session_id')
    if session_id:
        session = audit_db.get_session(session_id)
        if session and session['is_active']:
            return session_id
    
    # Create new session
    session_id = audit_db.create_session(
        ip_address=request.remote_addr,
        user_agent=request.headers.get('User-Agent', '')
    )
    return session_id


# Helper to calculate file hash
def calculate_file_hash(file_path):
    """Calculate SHA-256 hash of file"""
    sha256_hash = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for byte_block in iter(lambda: f.read(4096), b''):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


@app.route('/api/upload', methods=['POST'])
def upload_file():
    start_time = time.time()
    session_id = get_or_create_session()
    
    if 'file' not in request.files:
        audit_db.log_error('VALIDATION_ERROR', 'No file part in request', session_id=session_id, ip_address=request.remote_addr)
        return jsonify({'error': 'No file part'}), 400
    
    file = request.files['file']
    
    if file.filename == '':
        audit_db.log_error('VALIDATION_ERROR', 'No file selected', session_id=session_id, ip_address=request.remote_addr)
        return jsonify({'error': 'No selected file'}), 400
    
    if file and file.filename.endswith('.csv'):
        original_filename = file.filename
        filename = str(uuid.uuid4()) + '.csv'
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)
        
        # Get file size
        file_size = os.path.getsize(file_path)
        
        # Log file upload
        audit_db.log_file_upload(
            file_name=original_filename,
            file_size=file_size,
            compliance_type='dpdp',
            session_id=session_id,
            ip_address=request.remote_addr
        )
        
        # Calculate file hash
        file_hash = calculate_file_hash(file_path)
        
        # Check compliance
        report = checker.check_compliance(file_path)
        
        # Calculate execution time
        execution_time_ms = int((time.time() - start_time) * 1000)
        
        # Save to compliance history
        check_id = audit_db.save_compliance_check(
            report_data=report,
            compliance_type='dpdp',
            file_name=original_filename,
            file_hash=file_hash,
            session_id=session_id
        )
        
        # Log compliance check
        audit_db.log_compliance_check(
            compliance_type='dpdp',
            file_name=original_filename,
            records_processed=report.get('total_records', 0),
            score=report.get('overall_score', 0),
            risk_level=report.get('risk_level', 'Unknown'),
            execution_time_ms=execution_time_ms,
            session_id=session_id,
            ip_address=request.remote_addr,
            check_id=check_id
        )
        
        # Update session activity
        audit_db.update_session_activity(session_id)
        
        # Add check_id to report
        report['check_id'] = check_id
        report['session_id'] = session_id
        
        # Cleanup file
        os.remove(file_path)
        
        response = jsonify(report)
        response.set_cookie('session_id', session_id, max_age=30*24*60*60)  # 30 days
        return response
    
    audit_db.log_error('VALIDATION_ERROR', 'Invalid file type', details={'filename': file.filename}, session_id=session_id, ip_address=request.remote_addr)
    return jsonify({'error': 'Invalid file type. Please upload a CSV file'}), 400

@app.route('/api/rules')
def get_rules():
    """Get all DPDP Act 2023 rules"""
    return jsonify(DPDP_ACT_2023_RULES)

@app.route('/api/rules/<category>')
def get_rules_by_category(category):
    """Get rules by category"""
    if category in DPDP_ACT_2023_RULES:
        return jsonify(DPDP_ACT_2023_RULES[category])
    return jsonify({'error': 'Category not found'}), 404

@app.route('/api/sample-csv/<sample_type>')
def sample_csv(sample_type='basic'):
    # Generate different sample CSV datasets based on type
    if sample_type == 'healthcare':
        sample_data = {
            'patient_id': ['P001', 'P002', 'P003', 'P004', 'P005'],
            'name': ['Arjun Patel', 'Priya Sharma', 'Vikram Singh', 'Ananya Desai', 'Rahul Verma'],
            'email': ['arjun@example.com', 'priya@example.com', 'vikram@example.com', 'ananya@example.com', 'rahul@example.com'],
            'phone': ['9876543210', '8765432109', '7654321098', '6543210987', '5432109876'],
            'age': [45, 32, 58, 28, 41],
            'gender': ['Male', 'Female', 'Male', 'Female', 'Male'],
            'aadhaar': ['123456789012', '234567890123', '345678901234', '456789012345', '567890123456'],
            'pan': ['ABCDE1234F', 'FGHIJ5678K', 'LMNOP9012Q', 'QRSTU3456R', 'VWXYZ7890T'],
            'health_condition': ['Diabetes', 'Hypertension', 'Heart Disease', 'Arthritis', 'Allergy'],
            'blood_group': ['A+', 'B-', 'O+', 'AB+', 'A-'],
            'medication': ['Metformin', 'Lisinopril', 'Aspirin', 'Ibuprofen', 'Cetirizine'],
            'consent_obtained': [True, True, False, True, True],
            'consent_free': [True, True, True, True, True],
            'consent_specific': [True, True, True, True, True],
            'consent_informed': [True, True, True, True, True],
            'processing_purpose': ['Medical Treatment', 'Medical Treatment', 'Medical Treatment', 'Medical Treatment', 'Medical Treatment'],
            'retention_period': [84, 84, 84, 84, 84],
            'expiry_date': ['2031-01-15', '2031-02-20', '2031-03-10', '2031-04-05', '2031-05-12'],
            'data_protection_officer': [True, True, True, True, True],
            'security_measures': [True, True, True, True, True],
            'encryption': [True, True, True, True, True],
            'created_at': ['2024-01-15', '2024-02-20', '2024-03-10', '2024-04-05', '2024-05-12']
        }
        filename = 'healthcare_sample.csv'
    elif sample_type == 'financial':
        sample_data = {
            'customer_id': ['C001', 'C002', 'C003', 'C004', 'C005'],
            'name': ['Suresh Reddy', 'Meera Nair', 'Amit Shah', 'Neha Gupta', 'Karan Malhotra'],
            'email': ['suresh@example.com', 'meera@example.com', 'amit@example.com', 'neha@example.com', 'karan@example.com'],
            'phone': ['9876543210', '8765432109', '7654321098', '6543210987', '5432109876'],
            'account_number': ['1234567890', '2345678901', '3456789012', '4567890123', '5678901234'],
            'ifsc_code': ['ICIC0001234', 'HDFC0005678', 'SBI0009012', 'PNB0003456', 'AXIS0007890'],
            'credit_card': ['4111111111111111', '5500000000000004', '371449635398431', '6011111111111117', '3530111333300000'],
            'balance': [50000, 75000, 120000, 35000, 90000],
            'consent_obtained': [True, False, True, True, False],
            'consent_free': [True, True, True, True, True],
            'consent_specific': [True, True, True, True, True],
            'processing_purpose': ['Banking Services', 'Banking Services', 'Banking Services', 'Banking Services', 'Banking Services'],
            'retention_period': [120, 120, 120, 120, 120],
            'expiry_date': ['2034-12-31', '2036-06-30', '2034-09-30', '2037-03-31', '2035-08-31'],
            'data_protection_officer': [True, True, True, True, True],
            'security_measures': [True, True, True, True, True],
            'encryption': [True, True, True, True, True],
            'cross_border_transfer': [False, False, False, False, False],
            'created_at': ['2024-01-15', '2024-02-20', '2024-03-10', '2024-04-05', '2024-05-12']
        }
        filename = 'financial_sample.csv'
    elif sample_type == 'comprehensive':
        # Comprehensive sample with all DPDP compliance fields
        sample_data = {
            'customer_id': ['C001', 'C002', 'C003', 'C004', 'C005'],
            'name': ['Amit Kumar', 'Priya Singh', 'Rahul Verma', 'Sneha Patel', 'Vikram Mehta'],
            'email': ['amit@example.com', 'priya@example.com', 'rahul@example.com', 'sneha@example.com', 'vikram@example.com'],
            'phone': ['9876543210', '8765432109', '7654321098', '6543210987', '5432109876'],
            'age': [30, 25, 35, 28, 40],
            'gender': ['Male', 'Female', 'Male', 'Female', 'Male'],
            'address': ['123 Main St, Mumbai', '456 Park Ave, Delhi', '789 Market St, Bangalore', '321 Oak Rd, Pune', '654 Pine Ln, Hyderabad'],
            'city': ['Mumbai', 'Delhi', 'Bangalore', 'Pune', 'Hyderabad'],
            'state': ['Maharashtra', 'Delhi', 'Karnataka', 'Maharashtra', 'Telangana'],
            'pincode': ['400001', '110001', '560001', '411001', '500001'],
            'pan': ['ABCDE1234F', 'FGHIJ5678K', 'LMNOP9012Q', 'QRSTU3456R', 'VWXYZ7890T'],
            'aadhaar': ['123456789012', '234567890123', '345678901234', '456789012345', '567890123456'],
            # Consent fields
            'consent_obtained': [True, True, True, True, True],
            'consent_free': [True, True, True, True, True],
            'consent_specific': [True, True, True, True, True],
            'consent_informed': [True, True, True, True, True],
            'consent_unambiguous': [True, True, True, True, True],
            # Processing details
            'processing_purpose': ['Service Delivery', 'Service Delivery', 'Service Delivery', 'Service Delivery', 'Service Delivery'],
            'legal_basis': ['Consent', 'Consent', 'Consent', 'Consent', 'Consent'],
            # Retention
            'retention_period': [36, 36, 36, 36, 36],
            'expiry_date': ['2027-01-15', '2027-02-20', '2027-03-10', '2027-04-05', '2027-05-12'],
            # Security
            'data_protection_officer': [True, True, True, True, True],
            'security_measures': [True, True, True, True, True],
            'encryption': [True, True, True, True, True],
            'access_control': [True, True, True, True, True],
            # Rights
            'access_mechanism': [True, True, True, True, True],
            'correction_mechanism': [True, True, True, True, True],
            'erasure_mechanism': [True, True, True, True, True],
            'portability_mechanism': [True, True, True, True, True],
            # Grievance
            'grievance_officer': [True, True, True, True, True],
            # Audit
            'audit_trails': [True, True, True, True, True],
            'annual_audit': [True, True, True, True, True],
            # Breach notification
            'incident_response': [True, True, True, True, True],
            # Timestamps
            'created_at': ['2024-01-15', '2024-02-20', '2024-03-10', '2024-04-05', '2024-05-12'],
            'updated_at': ['2024-01-20', '2024-02-25', '2024-03-15', '2024-04-10', '2024-05-15']
        }
        filename = 'comprehensive_sample.csv'
    else:
        # Default basic dataset
        sample_data = {
            'name': ['John Doe', 'Jane Smith', 'Rajesh Kumar', 'Emily Johnson', 'Amit Patel'],
            'email': ['john@example.com', 'jane@example.com', 'rajesh@example.com', 'emily@example.com', 'amit@example.com'],
            'phone': ['9876543210', '8765432109', '7654321098', '6543210987', '5432109876'],
            'age': [30, 25, 35, 28, 32],
            'city': ['Mumbai', 'Delhi', 'Bangalore', 'Pune', 'Hyderabad'],
            'pan': ['ABCDE1234F', 'FGHIJ5678K', 'LMNOP9012Q', 'QRSTU3456R', 'VWXYZ7890T'],
            'consent_obtained': [True, False, True, True, False],
            'created_at': ['2024-01-15', '2024-02-20', '2024-03-10', '2024-04-05', '2024-05-12'],
            'data_source': ['Website', 'Referral', 'Walk-in', 'App', 'Social Media'],
            'last_login': ['2024-01-20', '2024-02-25', '2024-03-15', '2024-04-10', '2024-05-15'],
            'data_protection_officer': [True, True, True, True, True],
            'security_measures': [True, True, True, True, True],
            'incident_response': [True, True, True, True, True],
            'audit_trails': [True, True, True, True, True]
        }
        filename = 'basic_sample.csv'
    
    df = pd.DataFrame(sample_data)
    csv_content = df.to_csv(index=False)
    
    return csv_content, 200, {
        'Content-Type': 'text/csv',
        'Content-Disposition': f'attachment; filename="{filename}"'
    }


# SEBI Compliance API Endpoints
@app.route('/api/upload/sebi', methods=['POST'])
def upload_sebi_file():
    """Handle SEBI compliance file upload"""
    start_time = time.time()
    session_id = get_or_create_session()
    
    if 'file' not in request.files:
        audit_db.log_error('VALIDATION_ERROR', 'No file part in request', session_id=session_id, ip_address=request.remote_addr)
        return jsonify({'error': 'No file part'}), 400
    
    file = request.files['file']
    
    if file.filename == '':
        audit_db.log_error('VALIDATION_ERROR', 'No file selected', session_id=session_id, ip_address=request.remote_addr)
        return jsonify({'error': 'No selected file'}), 400
    
    if file and file.filename.endswith('.csv'):
        original_filename = file.filename
        filename = str(uuid.uuid4()) + '.csv'
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)
        
        # Get file size
        file_size = os.path.getsize(file_path)
        
        # Log file upload
        audit_db.log_file_upload(
            file_name=original_filename,
            file_size=file_size,
            compliance_type='sebi',
            session_id=session_id,
            ip_address=request.remote_addr
        )
        
        # Calculate file hash
        file_hash = calculate_file_hash(file_path)
        
        # Check SEBI compliance
        report = sebi_checker.check_compliance(file_path)
        
        # Calculate execution time
        execution_time_ms = int((time.time() - start_time) * 1000)
        
        # Save to compliance history
        check_id = audit_db.save_compliance_check(
            report_data=report,
            compliance_type='sebi',
            file_name=original_filename,
            file_hash=file_hash,
            session_id=session_id
        )
        
        # Log compliance check
        audit_db.log_compliance_check(
            compliance_type='sebi',
            file_name=original_filename,
            records_processed=report.get('total_records', 0),
            score=report.get('overall_score', 0),
            risk_level=report.get('risk_level', 'Unknown'),
            execution_time_ms=execution_time_ms,
            session_id=session_id,
            ip_address=request.remote_addr,
            check_id=check_id
        )
        
        # Update session activity
        audit_db.update_session_activity(session_id)
        
        # Add check_id to report
        report['check_id'] = check_id
        report['session_id'] = session_id
        
        # Cleanup file
        os.remove(file_path)
        
        response = jsonify(report)
        response.set_cookie('session_id', session_id, max_age=30*24*60*60)
        return response
    
    audit_db.log_error('VALIDATION_ERROR', 'Invalid file type', details={'filename': file.filename}, session_id=session_id, ip_address=request.remote_addr)
    return jsonify({'error': 'Invalid file type. Please upload a CSV file'}), 400


@app.route('/api/upload/both', methods=['POST'])
def upload_both_compliance():
    """Handle both DPDP and SEBI compliance check"""
    start_time = time.time()
    session_id = get_or_create_session()
    
    if 'file' not in request.files:
        audit_db.log_error('VALIDATION_ERROR', 'No file part in request', session_id=session_id, ip_address=request.remote_addr)
        return jsonify({'error': 'No file part'}), 400
    
    file = request.files['file']
    
    if file.filename == '':
        audit_db.log_error('VALIDATION_ERROR', 'No file selected', session_id=session_id, ip_address=request.remote_addr)
        return jsonify({'error': 'No selected file'}), 400
    
    if file and file.filename.endswith('.csv'):
        original_filename = file.filename
        filename = str(uuid.uuid4()) + '.csv'
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)
        
        # Get file size
        file_size = os.path.getsize(file_path)
        
        # Log file upload
        audit_db.log_file_upload(
            file_name=original_filename,
            file_size=file_size,
            compliance_type='both',
            session_id=session_id,
            ip_address=request.remote_addr
        )
        
        # Calculate file hash
        file_hash = calculate_file_hash(file_path)
        
        # Check both compliances
        dpdp_report = checker.check_compliance(file_path)
        sebi_report = sebi_checker.check_compliance(file_path)
        
        # Calculate execution time
        execution_time_ms = int((time.time() - start_time) * 1000)
        
        # Save both to compliance history
        dpdp_check_id = audit_db.save_compliance_check(
            report_data=dpdp_report,
            compliance_type='dpdp',
            file_name=original_filename,
            file_hash=file_hash,
            session_id=session_id
        )
        
        sebi_check_id = audit_db.save_compliance_check(
            report_data=sebi_report,
            compliance_type='sebi',
            file_name=original_filename,
            file_hash=file_hash,
            session_id=session_id
        )
        
        # Log compliance checks
        audit_db.log_compliance_check(
            compliance_type='dpdp',
            file_name=original_filename,
            records_processed=dpdp_report.get('total_records', 0),
            score=dpdp_report.get('overall_score', 0),
            risk_level=dpdp_report.get('risk_level', 'Unknown'),
            execution_time_ms=execution_time_ms,
            session_id=session_id,
            ip_address=request.remote_addr,
            check_id=dpdp_check_id
        )
        
        audit_db.log_compliance_check(
            compliance_type='sebi',
            file_name=original_filename,
            records_processed=sebi_report.get('total_records', 0),
            score=sebi_report.get('overall_score', 0),
            risk_level=sebi_report.get('risk_level', 'Unknown'),
            execution_time_ms=execution_time_ms,
            session_id=session_id,
            ip_address=request.remote_addr,
            check_id=sebi_check_id
        )
        
        # Update session activity
        audit_db.update_session_activity(session_id)
        
        # Add check_ids to reports
        dpdp_report['check_id'] = dpdp_check_id
        dpdp_report['session_id'] = session_id
        sebi_report['check_id'] = sebi_check_id
        sebi_report['session_id'] = session_id
        
        # Cleanup file
        os.remove(file_path)
        
        response = jsonify({
            'dpdp': dpdp_report,
            'sebi': sebi_report
        })
        response.set_cookie('session_id', session_id, max_age=30*24*60*60)
        return response
    
    audit_db.log_error('VALIDATION_ERROR', 'Invalid file type', details={'filename': file.filename}, session_id=session_id, ip_address=request.remote_addr)
    return jsonify({'error': 'Invalid file type. Please upload a CSV file'}), 400


@app.route('/api/device/audit', methods=['POST'])
def upload_device_audit():
    """Handle device audit JSON file upload and analysis"""
    import sys
    print("=== DEVICE_AUDIT: START ===", flush=True)
    sys.stdout.flush()
    
    start_time = time.time()
    session_id = get_or_create_session()
    
    if 'file' not in request.files:
        print("=== DEVICE_AUDIT: No file part ===", flush=True)
        audit_db.log_error('VALIDATION_ERROR', 'No file part in request', session_id=session_id, ip_address=request.remote_addr)
        return jsonify({'error': 'No file part'}), 400
    
    file = request.files['file']
    
    if file.filename == '':
        audit_db.log_error('VALIDATION_ERROR', 'No file selected', session_id=session_id, ip_address=request.remote_addr)
        return jsonify({'error': 'No selected file'}), 400
    
    if file and (file.filename.endswith('.json') or file.filename.endswith('.csv')):
        print("=== DEVICE_AUDIT: File type OK ===", flush=True)
        original_filename = file.filename
        filename = str(uuid.uuid4()) + '_' + file.filename
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        
        try:
            file.save(file_path)
            print("=== DEVICE_AUDIT: File saved ===", flush=True)
        except Exception as e:
            print(f"=== DEVICE_AUDIT: Error saving file: {e} ===", flush=True)
            return jsonify({'error': f'Error saving file: {e}'}), 400
        
        # Debug: check file exists and size
        file_size = os.path.getsize(file_path)
        print(f"=== DEVICE_AUDIT: File={original_filename}, size={file_size} ===")
        
        try:
            with open(file_path, 'r') as f:
                content = f.read()
                print(f"=== DEVICE_AUDIT: Content length={len(content)} ===")
                print(f"=== DEVICE_AUDIT: Content preview: {content[:200]} ===")
                
                if not content or len(content.strip()) == 0:
                    print(f"=== DEVICE_AUDIT: ERROR - File is empty! ===")
                    return jsonify({'error': 'File is empty', 'overall_score': 0}), 400
                
                # Try to parse JSON
                import json
                parsed = json.loads(content)
                print(f"=== DEVICE_AUDIT: JSON parsed OK, keys={list(parsed.keys())} ===")
        except json.JSONDecodeError as e:
            print(f"=== DEVICE_AUDIT: JSON PARSE ERROR at position {e.pos}: {e} ===")
            return jsonify({'error': f'Invalid JSON: {e}', 'overall_score': 0}), 400
        except Exception as e:
            print(f"=== DEVICE_AUDIT: File read error: {e} ===")
        
        audit_db.log_file_upload(
            file_name=original_filename,
            file_size=file_size,
            compliance_type='device_audit',
            session_id=session_id,
            ip_address=request.remote_addr
        )
        
        file_hash = calculate_file_hash(file_path)
        
        try:
            report = device_audit_checker.check_compliance(file_path)
            print(f"=== DEVICE_AUDIT: Report generated successfully ===")
            print(f"=== DEVICE_AUDIT: Score={report.get('overall_score')}, Risk={report.get('risk_level')} ===")
        except Exception as e:
            print(f"=== DEVICE_AUDIT: ERROR in check_compliance: {e} ===")
            report = {'error': str(e), 'overall_score': 0, 'risk_level': 'Unknown'}
        
        # Debug: print report content
        print(f"Device audit report: {report}")
        
        execution_time_ms = int((time.time() - start_time) * 1000)
        
        check_id = audit_db.save_compliance_check(
            report_data=report,
            compliance_type='device_audit',
            file_name=original_filename,
            file_hash=file_hash,
            session_id=session_id
        )
        
        audit_db.log_compliance_check(
            compliance_type='device_audit',
            file_name=original_filename,
            records_processed=report.get('total_checks', 0),
            score=report.get('overall_score', 0),
            risk_level=report.get('risk_level', 'Unknown'),
            execution_time_ms=execution_time_ms,
            session_id=session_id,
            ip_address=request.remote_addr,
            check_id=check_id
        )
        
        audit_db.update_session_activity(session_id)
        
        report['check_id'] = check_id
        report['session_id'] = session_id
        
        os.remove(file_path)
        
        response = jsonify(report)
        response.set_cookie('session_id', session_id, max_age=30*24*60*60)
        return response
    
    audit_db.log_error('VALIDATION_ERROR', 'Invalid file type', details={'filename': file.filename}, session_id=session_id, ip_address=request.remote_addr)
    return jsonify({'error': 'Invalid file type. Please upload a JSON or CSV file'}), 400


class DeviceAuditChecker:
    """Device Audit Checker for DPDP compliance"""
    
    def __init__(self):
        self.checklist = {
            'encryption_status': {
                'disk_encryption': {
                    'compliant_values': ['LUKS Enabled', 'BitLocker On', 'FileVault Enabled', 'Enabled', 'On'],
                    'partially_compliant': ['Partial', 'Not Configured'],
                    'non_compliant': ['Not Available', 'Not Configured', 'Disabled', 'No', 'LUKS Not Available'],
                    'weight': 15,
                    'dpdp_rule': 'SEC-4(5) - Reasonable security safeguards'
                },
                'home_encryption': {
                    'compliant_values': ['Enabled', 'On', 'ecryptfs'],
                    'partially_compliant': ['Not Configured'],
                    'non_compliant': ['Not Available', 'Not Configured', 'Disabled', 'No'],
                    'weight': 10,
                    'dpdp_rule': 'SEC-4(5) - Data at rest encryption'
                }
            },
            'access_controls': {
                'password_policy': {
                    'compliant_values': ['Compliant (min 8 chars)', 'Compliant (min 10 chars)', 'Compliant (min 12 chars)', 'min 10', 'min 12', 'Compliant'],
                    'partially_compliant': ['min 6', 'min 7', 'Not Configured'],
                    'non_compliant': ['min 4', 'min 5', 'Not Configured', 'No Policy', 'Non-Compliant'],
                    'weight': 12,
                    'dpdp_rule': 'SEC-4(5)(b) - Access control'
                },
                'screen_lock': {
                    'compliant_values': ['Enabled', '300', '180', '120', '60', 'Enabled (300s)', 'Enabled (180s)', 'Enabled (120s)', 'Enabled (60s)'],
                    'partially_compliant': ['420', '600', 'Not Configured or > 5 min'],
                    'non_compliant': ['Not Configured', 'Not Enabled', 'No', '0'],
                    'weight': 8,
                    'dpdp_rule': 'SEC-4(5)(b) - Unauthorized access prevention'
                },
                'auto_logout': {
                    'compliant_values': ['Enabled', '15', '30', '60'],
                    'partially_compliant': ['120', '300'],
                    'non_compliant': ['Not Configured', 'No', 'Never'],
                    'weight': 8,
                    'dpdp_rule': 'SEC-4(5)(b) - Session management'
                },
                'sudo_without_password': {
                    'compliant_values': ['No (Password Required)', 'No'],
                    'partially_compliant': [],
                    'non_compliant': ['Yes - Security Risk', 'Yes', 'No (Password Required)'],
                    'weight': 5,
                    'dpdp_rule': 'SEC-4(5)(b) - Access control'
                },
                'root_login_disabled': {
                    'compliant_values': ['Yes', 'Disabled', 'No (Password Required)'],
                    'partially_compliant': ['No or Not Checked'],
                    'non_compliant': ['No', 'Enabled'],
                    'weight': 10,
                    'dpdp_rule': 'SEC-4(5)(b) - Root access control'
                }
            },
            'software_security': {
                'firewall_status': {
                    'compliant_values': ['Enabled', 'active', 'ON', 'Enabled (UFW)', 'Enabled (iptables)'],
                    'partially_compliant': ['Not Available'],
                    'non_compliant': ['Disabled', 'inactive', 'OFF'],
                    'weight': 10,
                    'dpdp_rule': 'SEC-4(5) - Network security'
                },
                'antivirus_installed': {
                    'compliant_values': ['ClamAV', 'ClamAV Service', 'Windows Defender', 'Symantec', 'McAfee', 'Kaspersky', 'Available', 'Yes'],
                    'partially_compliant': [],
                    'non_compliant': ['Not Installed', 'No', 'Not Available'],
                    'weight': 10,
                    'dpdp_rule': 'SEC-4(5) - Malware protection'
                },
                'last_security_update': {
                    'compliant_values': ['Available', 'Up to date'],
                    'partially_compliant': [],
                    'non_compliant': ['Unknown', 'Not Checked'],
                    'weight': 5,
                    'dpdp_rule': 'SEC-4(5) - Patch management'
                },
                'open_ports_count': {
                    'compliant_values': [],
                    'partially_compliant': [],
                    'non_compliant': [],
                    'weight': 3,
                    'dpdp_rule': 'SEC-4(5) - Network security'
                },
                'approved_software_only': {
                    'compliant_values': ['Defined List Exists', 'Yes'],
                    'partially_compliant': [],
                    'non_compliant': ['No Approved List', 'No'],
                    'weight': 5,
                    'dpdp_rule': 'SEC-4(5) - Software control'
                }
            },
            'data_protection': {
                'data_at_rest_encrypted': {
                    'compliant_values': ['Encrypted', 'GPG Files Found', 'Yes'],
                    'partially_compliant': [],
                    'non_compliant': ['No', 'Not Configured', 'Not Encrypted', 'No Encrypted Files Detected'],
                    'weight': 15,
                    'dpdp_rule': 'SEC-4(5)(a) - Encryption at rest'
                },
                'sensitive_data_locations': {
                    'compliant_values': [],
                    'partially_compliant': [],
                    'non_compliant': [],
                    'weight': 3,
                    'dpdp_rule': 'SEC-4(5) - Data classification'
                },
                'backup_configured': {
                    'compliant_values': ['Configured', 'Yes', 'Backup Directory Exists', 'Enabled'],
                    'partially_compliant': [],
                    'non_compliant': ['Not Configured', 'No', 'Not Enabled'],
                    'weight': 8,
                    'dpdp_rule': 'SEC-4(5)(d) - Data backup'
                }
            },
            'network_security': {
                'vpn_configured': {
                    'compliant_values': ['Configured', 'Yes', 'OpenVPN Installed', 'Available'],
                    'partially_compliant': [],
                    'non_compliant': ['Not Configured', 'No', 'Not Available'],
                    'weight': 8,
                    'dpdp_rule': 'SEC-4(5) - Secure communication'
                },
                'dns_secure': {
                    'compliant_values': ['Secure (Cloudflare/Google/Quad9)', '8.8.8.8', '1.1.1.1', '9.9.9.9'],
                    'partially_compliant': [],
                    'non_compliant': ['Standard DNS', 'Not Configured'],
                    'weight': 5,
                    'dpdp_rule': 'SEC-4(5) - DNS security'
                },
                'remote_access_secure': {
                    'compliant_values': ['SSH Key-Based Only', 'NLA Enabled (Secure)', 'Secure'],
                    'partially_compliant': ['SSH Enabled (Check Keys)'],
                    'non_compliant': ['Not Secure', 'Password Auth Enabled', 'Vulnerable', 'SSH Not Active'],
                    'weight': 10,
                    'dpdp_rule': 'SEC-4(5)(b) - Remote access control'
                }
            },
            'browser_security': {
                'default_browser': {
                    'compliant_values': ['Firefox', 'Chrome', 'Chromium'],
                    'partially_compliant': [],
                    'non_compliant': ['Unknown'],
                    'weight': 3,
                    'dpdp_rule': 'SEC-4(5) - Browser security'
                }
            },
            'incident_response': {
                'remote_wipe_capability': {
                    'compliant_values': ['Available', 'Yes', 'Configured', 'LUKS Available'],
                    'partially_compliant': [],
                    'non_compliant': ['Not Configured', 'No', 'Not Available'],
                    'weight': 8,
                    'dpdp_rule': 'SEC-14 - Breach response capability'
                },
                'emergency_contacts_available': {
                    'compliant_values': ['Yes', 'Documented', 'Available'],
                    'partially_compliant': [],
                    'non_compliant': ['No', 'Not Documented', 'Unknown'],
                    'weight': 3,
                    'dpdp_rule': 'SEC-15 - Grievance redressal'
                },
                'knows_breach_procedure': {
                    'compliant_values': ['Yes', 'Documented', 'Available'],
                    'partially_compliant': [],
                    'non_compliant': ['No', 'Not Documented', 'Unknown'],
                    'weight': 5,
                    'dpdp_rule': 'SEC-15 - Grievance redressal'
                }
            }
        }
        
    def check_compliance(self, file_path):
        """Analyze device audit JSON file against DPDP checklist"""
        try:
            import json
            
            with open(file_path, 'r') as f:
                audit_data = json.load(f)
            
            print(f"DEBUG: Loaded audit data keys: {list(audit_data.keys())}")
            
            compliance_report = {
                'overall_score': 0,
                'total_checks': 0,
                'passed_checks': 0,
                'failed_checks': 0,
                'partial_checks': 0,
                'risk_level': 'Unknown',
                'audit_metadata': audit_data.get('audit_metadata', {}),
                'compliance_status': {},
                'compliance_issues': [],
                'compliant_items': [],
                'recommendations': [],
                'dpdp_rules_mapped': {}
            }
            
            total_weight = 0
            earned_weight = 0
            
            # Debug: print what categories are in the audit data
            print(f"DEBUG: Audit data categories: {[k for k in audit_data.keys() if not k.startswith('_')]}")
            print(f"DEBUG: Checklist categories: {list(self.checklist.keys())}")
            
            for category, checks in self.checklist.items():
                compliance_report['compliance_status'][category] = {}
                category_weight = 0
                category_score = 0
                
                audit_category_data = audit_data.get(category, {})
                print(f"DEBUG: Checking category '{category}', found data keys: {list(audit_category_data.keys()) if isinstance(audit_category_data, dict) else 'not a dict'}")
                
                for check_name, check_config in checks.items():
                    compliance_report['total_checks'] += 1
                    category_weight += check_config['weight']
                    total_weight += check_config['weight']
                    
                    actual_value = audit_category_data.get(check_name, 'Not Checked') if isinstance(audit_category_data, dict) else 'Not Checked'
                    actual_value_str = str(actual_value).strip()
                    
                    print(f"DEBUG: Check '{check_name}' = '{actual_value_str}'")
                    
                    dpdp_rule = check_config['dpdp_rule']
                    if dpdp_rule not in compliance_report['dpdp_rules_mapped']:
                        compliance_report['dpdp_rules_mapped'][dpdp_rule] = {
                            'categories': [],
                            'status': 'Pending'
                        }
                    compliance_report['dpdp_rules_mapped'][dpdp_rule]['categories'].append(check_name)
                    
                    if actual_value_str in check_config['compliant_values']:
                        compliance_report['passed_checks'] += 1
                        category_score += check_config['weight']
                        earned_weight += check_config['weight']
                        compliance_report['compliant_items'].append(f"{category}.{check_name}: {actual_value}")
                        compliance_report['compliance_status'][category][check_name] = {
                            'status': 'Compliant',
                            'value': actual_value
                        }
                        compliance_report['dpdp_rules_mapped'][dpdp_rule]['status'] = 'Compliant'
                        
                    elif actual_value_str in check_config['partially_compliant']:
                        compliance_report['partial_checks'] += 1
                        partial_weight = check_config['weight'] * 0.5
                        category_score += partial_weight
                        earned_weight += partial_weight
                        compliance_report['compliance_issues'].append(f"{category}.{check_name}: {actual_value} (Partial)")
                        compliance_report['compliance_status'][category][check_name] = {
                            'status': 'Partial',
                            'value': actual_value
                        }
                        if compliance_report['dpdp_rules_mapped'][dpdp_rule]['status'] != 'Compliant':
                            compliance_report['dpdp_rules_mapped'][dpdp_rule]['status'] = 'Partial'
                            
                    elif actual_value_str in check_config['non_compliant'] or actual_value_str == 'Not Checked':
                        compliance_report['failed_checks'] += 1
                        compliance_report['compliance_issues'].append(f"{category}.{check_name}: {actual_value} (Non-Compliant)")
                        compliance_report['compliance_status'][category][check_name] = {
                            'status': 'Non-Compliant',
                            'value': actual_value,
                            'required': check_config['compliant_values']
                        }
                        compliance_report['dpdp_rules_mapped'][dpdp_rule]['status'] = 'Non-Compliant'
                        
                        recommendation = self._get_recommendation(category, check_name)
                        if recommendation:
                            compliance_report['recommendations'].append(recommendation)
                    else:
                        compliance_report['partial_checks'] += 1
                        compliance_report['compliance_issues'].append(f"{category}.{check_name}: {actual_value} (Unknown)")
                        compliance_report['compliance_status'][category][check_name] = {
                            'status': 'Unknown',
                            'value': actual_value
                        }
                
                if category_weight > 0:
                    category_percentage = (category_score / category_weight) * 100
                    compliance_report['compliance_status'][category]['_score'] = category_percentage
            
            if total_weight > 0:
                compliance_report['overall_score'] = round((earned_weight / total_weight) * 100, 2)
            else:
                compliance_report['overall_score'] = 0
            
            compliance_report['risk_level'] = self._determine_risk_level(compliance_report['overall_score'])
            
            if not compliance_report['recommendations']:
                compliance_report['recommendations'].append('All device security controls are compliant with DPDP Act requirements')
            
            return compliance_report
            
        except Exception as e:
            return {'error': str(e), 'overall_score': 0}
    
    def _determine_risk_level(self, score):
        if score >= 80:
            return 'Low'
        elif score >= 60:
            return 'Medium'
        elif score >= 40:
            return 'High'
        else:
            return 'Critical'
    
    def _get_recommendation(self, category, check_name):
        recommendations = {
            'encryption_status': {
                'disk_encryption': 'Enable full disk encryption (BitLocker/FileVault/LUKS) to protect personal data at rest',
                'file_encryption_efs': 'Enable Windows EFS or native encryption for sensitive files'
            },
            'access_controls': {
                'password_policy': 'Configure minimum password length of 8+ characters with complexity requirements',
                'screen_lock': 'Enable screen lock with timeout of 5 minutes or less',
                'auto_logout': 'Configure automatic logout after 15-30 minutes of inactivity',
                'guest_account_disabled': 'Disable guest account to prevent unauthorized access',
                'root_login_disabled': 'Disable direct root login; use sudo for administrative tasks'
            },
            'software_security': {
                'firewall_status': 'Enable firewall (UFW/iptables/Windows Firewall) to control network traffic',
                'antivirus_installed': 'Install and enable antivirus software for malware protection',
                'uac_enabled': 'Enable User Account Control to prevent unauthorized system changes'
            },
            'data_protection': {
                'data_at_rest_encrypted': 'Enable encryption for personal data stored on device',
                'backup_configured': 'Configure regular encrypted backups of critical data'
            },
            'network_security': {
                'vpn_configured': 'Configure VPN for secure remote access to corporate resources',
                'remote_access_secure': 'Use key-based authentication and NLA for remote access'
            },
            'incident_response': {
                'remote_wipe_capability': 'Enable remote wipe capability for lost/stolen device scenarios',
                'knows_breach_procedure': 'Document and communicate data breach response procedures to all users'
            }
        }
        return recommendations.get(category, {}).get(check_name, '')


device_audit_checker = DeviceAuditChecker()


@app.route('/api/sebi/rules')
def get_sebi_rules():
    """Get all SEBI rules"""
    return jsonify(get_all_sebi_rules())


@app.route('/api/sebi/rules/<category>')
def get_sebi_rules_by_category(category):
    """Get SEBI rules by category"""
    all_rules = get_all_sebi_rules()
    if category in all_rules:
        return jsonify(all_rules[category])
    return jsonify({'error': 'Category not found'}), 404


@app.route('/api/sample-csv/sebi/<sample_type>')
def sample_sebi_csv(sample_type='basic'):
    """Generate SEBI compliance sample CSV datasets"""
    if sample_type == 'high_compliance':
        # Company with high SEBI compliance
        sample_data = {
            'company_name': ['Tech Innovations Ltd', 'Tech Innovations Ltd', 'Tech Innovations Ltd'],
            'cin_number': ['U72200MH2020PLC123456', 'U72200MH2020PLC123456', 'U72200MH2020PLC123456'],
            'company_type': ['Public Limited', 'Public Limited', 'Public Limited'],
            'industry': ['Technology', 'Technology', 'Technology'],
            
            # Financial Data (in rupees)
            'net_profit_y1': [250000000, 250000000, 250000000],  # 25 crore
            'net_profit_y2': [200000000, 200000000, 200000000],  # 20 crore
            'net_profit_y3': [180000000, 180000000, 180000000],  # 18 crore
            'net_worth': [1500000000, 1500000000, 1500000000],  # 150 crore
            'total_assets': [2500000000, 2500000000, 2500000000],  # 250 crore
            'total_liabilities': [1000000000, 1000000000, 1000000000],  # 100 crore
            'shareholders_equity': [1500000000, 1500000000, 1500000000],  # 150 crore
            'total_revenue': [5000000000, 5000000000, 5000000000],  # 500 crore
            'total_expenses': [4500000000, 4500000000, 4500000000],  # 450 crore
            'operating_cash_flow': [300000000, 300000000, 300000000],  # 30 crore
            'tangible_assets': [800000000, 800000000, 800000000],  # 80 crore
            
            # Capital Structure
            'issued_capital': [150000000, 150000000, 150000000],  # 15 crore
            'issue_size': [200000000, 200000000, 200000000],  # 20 crore
            'promoter_shares': [35, 35, 35],  # 35%
            'promoter_contribution_pct': [25, 25, 25],  # 25%
            'public_shares': [25, 25, 25],  # 25%
            'public_shareholding_pct': [25, 25, 25],  # 25%
            'lock_in_period': [3, 3, 3],  # 3 years
            
            # Board Composition
            'board_size': [8, 8, 8],
            'executive_directors': [3, 3, 3],
            'non_executive_directors': [5, 5, 5],
            'independent_directors': [4, 4, 4],
            'women_directors': [2, 2, 2],
            'chairman_type': ['Non-Executive', 'Non-Executive', 'Non-Executive'],
            'positions_separated': [True, True, True],
            
            # Board Committees
            'audit_committee_exists': [True, True, True],
            'audit_committee_members': [4, 4, 4],
            'nrc_exists': [True, True, True],
            'src_exists': [True, True, True],
            'rmc_exists': [True, True, True],
            'csr_committee_exists': [True, True, True],
            
            # Disclosures
            'quarterly_results_filed': [True, True, True],
            'shareholding_pattern_filed': [True, True, True],
            'cg_report_filed': [True, True, True],
            'annual_report_filed': [True, True, True],
            
            # Audit
            'statutory_audit_completed': [True, True, True],
            'secretarial_audit_completed': [True, True, True],
            'internal_audit_exists': [True, True, True],
            'cost_audit_completed': [True, True, True],
            
            # Legal
            'litigation_disclosed': [True, True, True],
            'regulatory_actions_disclosed': [True, True, True],
            'statutory_dues_paid': [True, True, True],
            'roc_filings_updated': [True, True, True],
            
            # Financial Ratios
            'debt_equity_ratio': [0.5, 0.5, 0.5],
            'current_ratio': [2.1, 2.1, 2.1],
            'roe': [16.5, 16.5, 16.5],
            'eps': [25, 25, 25],
            
            # Additional
            'related_party_transactions': [50000000, 50000000, 50000000],  # 5 crore
            'contingent_liabilities': [10000000, 10000000, 10000000],  # 1 crore
            'annual_turnover': [5000000000, 5000000000, 5000000000]  # 500 crore
        }
        filename = 'sebi_high_compliance_sample.csv'
        
    elif sample_type == 'medium_compliance':
        # Company with medium SEBI compliance
        sample_data = {
            'company_name': ['Growth Industries Ltd', 'Growth Industries Ltd'],
            'cin_number': ['U72300MH2019PLC234567', 'U72300MH2019PLC234567'],
            'company_type': ['Public Limited', 'Public Limited'],
            'industry': ['Manufacturing', 'Manufacturing'],
            
            # Financial Data
            'net_profit_y1': [100000000, 100000000],  # 10 crore
            'net_profit_y2': [80000000, 80000000],  # 8 crore
            'net_profit_y3': [-20000000, -20000000],  # -2 crore (loss)
            'net_worth': [500000000, 500000000],  # 50 crore
            'total_assets': [800000000, 800000000],  # 80 crore
            'total_liabilities': [300000000, 300000000],  # 30 crore
            'shareholders_equity': [500000000, 500000000],  # 50 crore
            'total_revenue': [1500000000, 1500000000],  # 150 crore
            'total_expenses': [1400000000, 1400000000],  # 140 crore
            'tangible_assets': [400000000, 400000000],  # 40 crore
            
            # Capital Structure
            'issued_capital': [100000000, 100000000],  # 10 crore
            'issue_size': [100000000, 100000000],  # 10 crore
            'promoter_contribution_pct': [20, 20],  # 20%
            'public_shareholding_pct': [20, 20],  # 20% (below 25%)
            
            # Board Composition
            'board_size': [6, 6],
            'executive_directors': [3, 3],
            'non_executive_directors': [3, 3],  # 50%
            'independent_directors': [2, 2],  # 33%
            'women_directors': [1, 1],  # 1 woman director
            'chairman_type': ['Executive', 'Executive'],
            
            # Board Committees
            'audit_committee_exists': [True, True],
            'nrc_exists': [True, True],
            'src_exists': [False, False],  # Missing
            'rmc_exists': [False, False],
            
            # Disclosures
            'quarterly_results_filed': [True, True],
            'shareholding_pattern_filed': [True, True],
            'cg_report_filed': [False, False],
            'annual_report_filed': [True, True],
            
            # Audit
            'statutory_audit_completed': [True, True],
            'secretarial_audit_completed': [False, False],  # Missing
            'internal_audit_exists': [True, True],
            
            # Legal
            'litigation_disclosed': [True, True],
            'regulatory_actions_disclosed': [True, True],
            'statutory_dues_paid': [True, True],
            'roc_filings_updated': [True, True],
            
            # Additional
            'related_party_transactions': [30000000, 30000000],
            'annual_turnover': [1500000000, 1500000000]
        }
        filename = 'sebi_medium_compliance_sample.csv'
        
    elif sample_type == 'low_compliance':
        # Company with low SEBI compliance
        sample_data = {
            'company_name': ['Startup Ventures Ltd'],
            'cin_number': ['U72400MH2022PLC345678'],
            'company_type': ['Public Limited'],
            'industry': ['Services'],
            
            # Financial Data
            'net_profit_y1': [-50000000],  # -5 crore (loss)
            'net_profit_y2': [-30000000],  # -3 crore (loss)
            'net_profit_y3': [-10000000],  # -1 crore (loss)
            'net_worth': [50000000],  # 50 lakh
            'total_assets': [100000000],  # 1 crore
            'total_revenue': [20000000],  # 20 lakh
            
            # Capital Structure
            'issued_capital': [5000000],  # 5 lakh (below minimum)
            'promoter_contribution_pct': [10],  # 10% (below 20%)
            'public_shareholding_pct': [10],  # 10% (below 25%)
            
            # Board Composition
            'board_size': [3],
            'executive_directors': [2],
            'non_executive_directors': [1],  # 33% (below 50%)
            'independent_directors': [0],  # 0% (below requirement)
            'women_directors': [0],  # 0 (below requirement)
            
            # Board Committees
            'audit_committee_exists': [False],
            'nrc_exists': [False],
            'src_exists': [False],
            
            # Disclosures
            'quarterly_results_filed': [False],
            'cg_report_filed': [False],
            'annual_report_filed': [False],
            
            # Audit
            'statutory_audit_completed': [False],
            'secretarial_audit_completed': [False],
            'internal_audit_exists': [False],
            
            # Legal
            'litigation_disclosed': [False],
            'statutory_dues_paid': [False],
            'roc_filings_updated': [False]
        }
        filename = 'sebi_low_compliance_sample.csv'
        
    else:
        # Basic SEBI sample
        sample_data = {
            'company_name': ['ABC Manufacturing Ltd', 'ABC Manufacturing Ltd'],
            'cin_number': ['U74999MH2021PLC456789', 'U74999MH2021PLC456789'],
            'company_type': ['Public Limited', 'Public Limited'],
            
            # Financial Data
            'net_profit': [50000000, 50000000],  # 5 crore
            'net_worth': [200000000, 200000000],  # 20 crore
            'total_assets': [500000000, 500000000],  # 50 crore
            'total_revenue': [800000000, 800000000],  # 80 crore
            
            # Capital Structure
            'issued_capital': [100000000, 100000000],  # 10 crore
            'promoter_contribution_pct': [22, 22],  # 22%
            'public_shareholding_pct': [25, 25],  # 25%
            
            # Board
            'board_size': [5, 5],
            'independent_directors': [2, 2],
            'women_directors': [1, 1],
            
            # Committees
            'audit_committee_exists': [True, True],
            'nrc_exists': [True, True],
            
            # Audit
            'statutory_audit_completed': [True, True],
            'secretarial_audit_completed': [True, True],
            
            # Legal
            'litigation_disclosed': [True, True],
            'roc_filings_updated': [True, True]
        }
        filename = 'sebi_basic_sample.csv'
    
    df = pd.DataFrame(sample_data)
    csv_content = df.to_csv(index=False)
    
    return csv_content, 200, {
        'Content-Type': 'text/csv',
        'Content-Disposition': f'attachment; filename="{filename}"'
    }


# Report Generation API Endpoints
@app.route('/api/sample-csv/both/<sample_type>')
def sample_both_csv(sample_type='complete'):
    """Generate combined DPDP + SEBI compliance sample CSV"""
    # Return the pre-created sample file
    try:
        return send_file('sample_both_compliance.csv', 
                        mimetype='text/csv',
                        as_attachment=True,
                        download_name='both_compliance_sample.csv')
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/report/pdf/dpdp', methods=['POST'])
def generate_dpdp_pdf_report():
    """Generate PDF report for DPDP compliance"""
    try:
        report_data = request.get_json()
        if not report_data:
            return jsonify({'error': 'No report data provided'}), 400
        
        # Accept combined payloads from a prior both-report page state
        if isinstance(report_data, dict) and report_data.get('combined') and 'dpdp' in report_data:
            report_data = report_data['dpdp']
        
        print(f"[PDF DPDP] Generating report with data keys: {list(report_data.keys()) if isinstance(report_data, dict) else type(report_data)}")
        pdf_buffer = report_generator.generate_pdf_report(report_data, 'dpdp')
        print(f"[PDF DPDP] PDF generated successfully, size: {len(pdf_buffer.getvalue())}")
        
        return send_file(
            pdf_buffer,
            mimetype='application/pdf',
            as_attachment=True,
            download_name=f'dpdp_compliance_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf'
        )
    except Exception as e:
        import traceback
        print(f"[PDF DPDP ERROR] {str(e)}")
        print(traceback.format_exc())
        return jsonify({'error': str(e)}), 500


@app.route('/api/report/pdf/sebi', methods=['POST'])
def generate_sebi_pdf_report():
    """Generate PDF report for SEBI compliance"""
    try:
        report_data = request.get_json()
        if not report_data:
            return jsonify({'error': 'No report data provided'}), 400
        
        if isinstance(report_data, dict) and report_data.get('combined') and 'sebi' in report_data:
            report_data = report_data['sebi']
        
        pdf_buffer = report_generator.generate_pdf_report(report_data, 'sebi')
        
        return send_file(
            pdf_buffer,
            mimetype='application/pdf',
            as_attachment=True,
            download_name=f'sebi_compliance_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf'
        )
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/report/excel/dpdp', methods=['POST'])
def generate_dpdp_excel_report():
    """Generate Excel report for DPDP compliance"""
    try:
        report_data = request.get_json()
        if not report_data:
            return jsonify({'error': 'No report data provided'}), 400
        
        print(f"[EXCEL DPDP] Generating report with data keys: {list(report_data.keys()) if isinstance(report_data, dict) else type(report_data)}")
        
        if isinstance(report_data, dict) and report_data.get('combined') and 'dpdp' in report_data:
            report_data = report_data['dpdp']
        
        excel_buffer = report_generator.generate_excel_report(report_data, 'dpdp')
        print(f"[EXCEL DPDP] Excel generated successfully, size: {len(excel_buffer.getvalue())}")
        
        return send_file(
            excel_buffer,
            mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            as_attachment=True,
            download_name=f'dpdp_compliance_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.xlsx'
        )
    except Exception as e:
        import traceback
        print(f"[EXCEL DPDP ERROR] {str(e)}")
        print(traceback.format_exc())
        return jsonify({'error': str(e)}), 500
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/report/excel/sebi', methods=['POST'])
def generate_sebi_excel_report():
    """Generate Excel report for SEBI compliance"""
    try:
        report_data = request.get_json()
        if not report_data:
            return jsonify({'error': 'No report data provided'}), 400
        
        if isinstance(report_data, dict) and report_data.get('combined') and 'sebi' in report_data:
            report_data = report_data['sebi']
        
        excel_buffer = report_generator.generate_excel_report(report_data, 'sebi')
        
        return send_file(
            excel_buffer,
            mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            as_attachment=True,
            download_name=f'sebi_compliance_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.xlsx'
        )
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/report/both', methods=['POST'])
@app.route('/api/report/download', methods=['POST'])
def generate_both_reports():
    """Generate both PDF and Excel reports for combined compliance types"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        report_type = data.get('report_type', 'pdf')  # pdf or excel
        compliance_type = data.get('compliance_type', 'dpdp')  # dpdp or sebi
        report_data = data.get('report_data', {})
        
        if report_type == 'pdf':
            buffer = report_generator.generate_pdf_report(report_data, compliance_type)
            mimetype = 'application/pdf'
            extension = 'pdf'
        else:
            buffer = report_generator.generate_excel_report(report_data, compliance_type)
            mimetype = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
            extension = 'xlsx'
        
        # Generate filename based on compliance type
        if compliance_type == 'both':
            filename_prefix = 'dpdp_sebi'
        elif compliance_type == 'dpdp':
            filename_prefix = 'dpdp'
        elif compliance_type == 'sebi':
            filename_prefix = 'sebi'
        else:
            filename_prefix = 'compliance'
        
        return send_file(
            buffer,
            mimetype=mimetype,
            as_attachment=True,
            download_name=f'{filename_prefix}_compliance_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.{extension}'
        )
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ==================== AUDIT & HISTORY API ENDPOINTS ====================

@app.route('/api/audit/logs', methods=['GET'])
def get_audit_logs():
    """Get audit logs with filtering"""
    filters = {
        'event_type': request.args.get('event_type'),
        'event_category': request.args.get('event_category'),
        'compliance_type': request.args.get('compliance_type'),
        'status': request.args.get('status'),
        'date_from': request.args.get('date_from'),
        'date_to': request.args.get('date_to'),
        'search': request.args.get('search')
    }
    # Remove None values
    filters = {k: v for k, v in filters.items() if v}
    
    limit = int(request.args.get('limit', 100))
    offset = int(request.args.get('offset', 0))
    
    logs = audit_db.get_audit_logs(filters=filters, limit=limit, offset=offset)
    total = audit_db.get_audit_log_count(filters=filters)
    
    return jsonify({
        'logs': logs,
        'total': total,
        'limit': limit,
        'offset': offset
    })


@app.route('/api/audit/summary', methods=['GET'])
def get_audit_summary():
    """Get audit summary for dashboard"""
    days = int(request.args.get('days', 7))
    summary = audit_db.get_audit_summary(days=days)
    return jsonify(summary)


@app.route('/api/audit/export', methods=['GET'])
def export_audit_logs():
    """Export audit logs as JSON"""
    filters = {
        'event_type': request.args.get('event_type'),
        'event_category': request.args.get('event_category'),
        'date_from': request.args.get('date_from'),
        'date_to': request.args.get('date_to')
    }
    filters = {k: v for k, v in filters.items() if v}
    
    json_data = audit_db.export_audit_logs_to_json(filters=filters)
    return json_data, 200, {
        'Content-Type': 'application/json',
        'Content-Disposition': f'attachment; filename="audit_logs_{datetime.now().strftime("%Y%m%d")}.json"'
    }


@app.route('/api/history', methods=['GET'])
def get_compliance_history():
    """Get compliance check history"""
    filters = {
        'compliance_type': request.args.get('compliance_type'),
        'risk_level': request.args.get('risk_level'),
        'min_score': float(request.args.get('min_score')) if request.args.get('min_score') else None,
        'max_score': float(request.args.get('max_score')) if request.args.get('max_score') else None,
        'date_from': request.args.get('date_from'),
        'date_to': request.args.get('date_to'),
        'file_name': request.args.get('file_name')
    }
    filters = {k: v for k, v in filters.items() if v is not None}
    
    limit = int(request.args.get('limit', 50))
    offset = int(request.args.get('offset', 0))
    
    history = audit_db.get_compliance_history(filters=filters, limit=limit, offset=offset)
    return jsonify(history)


@app.route('/api/history/delete', methods=['POST'])
def delete_check_record():
    """Delete a compliance check record"""
    data = request.get_json()
    check_id = data.get('check_id')
    
    if not check_id:
        return jsonify({'success': False, 'message': 'Check ID required'}), 400
    
    success = audit_db.delete_compliance_check(check_id)
    
    if success:
        return jsonify({'success': True, 'message': 'Record deleted successfully'})
    return jsonify({'success': False, 'message': 'Failed to delete record'}), 500


@app.route('/api/history/<check_id>', methods=['GET'])
def get_compliance_by_check_id(check_id):
    """Get a specific compliance check by ID"""
    result = audit_db.get_compliance_by_id(check_id)
    if result:
        return jsonify(result)
    return jsonify({'error': 'Check not found'}), 404


@app.route('/api/history/<check_id>/versions', methods=['GET'])
def get_report_version_history(check_id):
    """Get version history for a compliance check"""
    versions = audit_db.get_report_versions(check_id)
    return jsonify(versions)


@app.route('/api/statistics', methods=['GET'])
def get_compliance_statistics():
    """Get compliance statistics for dashboard"""
    days = int(request.args.get('days', 30))
    stats = audit_db.get_compliance_statistics(days=days)
    return jsonify(stats)


# ==================== AUTHENTICATION API ENDPOINTS ====================

# Simple token storage (in production, use Redis or database)
active_tokens = {}

def generate_token():
    """Generate a secure random token"""
    return secrets.token_hex(32)

def token_required(f):
    """Decorator for routes that require authentication"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.cookies.get('auth_token') or request.headers.get('Authorization', '').replace('Bearer ', '')
        
        if not token:
            return jsonify({'error': 'Authentication required', 'code': 'AUTH_REQUIRED'}), 401
        
        if token not in active_tokens:
            return jsonify({'error': 'Invalid or expired token', 'code': 'INVALID_TOKEN'}), 401
        
        user_id = active_tokens[token]['user_id']
        
        # Check if token is expired (24 hours)
        token_time = active_tokens[token]['created_at']
        if datetime.now() - token_time > timedelta(hours=24):
            del active_tokens[token]
            return jsonify({'error': 'Token expired', 'code': 'TOKEN_EXPIRED'}), 401
        
        # Get user info
        user = audit_db.get_user_by_id(user_id)
        if not user or not user.get('is_active'):
            return jsonify({'error': 'User not found or inactive', 'code': 'USER_INVALID'}), 401
        
        g.current_user = user
        g.current_token = token
        
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    """Decorator for routes that require admin role"""
    @wraps(f)
    @token_required
    def decorated(*args, **kwargs):
        if g.current_user.get('role') != 'admin':
            return jsonify({'error': 'Admin access required', 'code': 'ADMIN_REQUIRED'}), 403
        return f(*args, **kwargs)
    return decorated


@app.route('/api/auth/register', methods=['POST'])
def register():
    """Register a new user"""
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    email = data.get('email', '').strip().lower()
    password = data.get('password', '')
    full_name = data.get('full_name', '').strip()
    organization = data.get('organization', '').strip()
    
    # Validation
    if not email or not password:
        return jsonify({'error': 'Email and password are required'}), 400
    
    if len(password) < 8:
        return jsonify({'error': 'Password must be at least 8 characters'}), 400
    
    if not re.match(r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$', email):
        return jsonify({'error': 'Invalid email format'}), 400
    
    # Check if user already exists
    existing_user = audit_db.get_user_by_email(email)
    if existing_user:
        return jsonify({'error': 'Email already registered'}), 409
    
    # Create user
    password_hash = generate_password_hash(password)
    user_id = audit_db.create_user(
        email=email,
        password_hash=password_hash,
        full_name=full_name,
        organization=organization,
        role='user'
    )
    
    if not user_id:
        return jsonify({'error': 'Failed to create user'}), 500
    
    # Log the registration
    audit_db.log_event(
        event_type='USER_REGISTER',
        event_category='AUTH',
        description=f'New user registered: {email}',
        user_id=user_id
    )
    
    return jsonify({
        'message': 'User registered successfully',
        'user_id': user_id
    }), 201


@app.route('/api/auth/login', methods=['POST'])
def login():
    """Login user"""
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    email = data.get('email', '').strip().lower()
    password = data.get('password', '')
    
    if not email or not password:
        return jsonify({'error': 'Email and password are required'}), 400
    
    # Get user
    user = audit_db.get_user_by_email(email)
    
    if not user:
        return jsonify({'error': 'Invalid email address. Please register first.'}), 401
    
    if not user.get('is_active'):
        return jsonify({'error': 'Account is deactivated'}), 403
    
    # Check password
    if not check_password_hash(user.get('password_hash', ''), password):
        return jsonify({'error': 'Wrong password. Please try again.'}), 401
    
    # Generate token
    token = generate_token()
    active_tokens[token] = {
        'user_id': user['user_id'],
        'created_at': datetime.now()
    }
    
    # Update last login
    audit_db.update_user_last_login(user['user_id'])
    
    # Log the login
    session_id = get_or_create_session()
    audit_db.log_user_login(user['user_id'], session_id, request.remote_addr)
    
    # Create response
    response = make_response(jsonify({
        'message': 'Login successful',
        'user': {
            'user_id': user['user_id'],
            'email': user['email'],
            'full_name': user['full_name'],
            'organization': user['organization'],
            'role': user['role']
        }
    }))
    
    # Set cookie
    response.set_cookie(
        'auth_token',
        token,
        max_age=24*60*60,  # 24 hours
        httponly=True,
        samesite='Lax'
    )
    
    return response


@app.route('/api/auth/logout', methods=['POST'])
def logout():
    """Logout user"""
    token = request.cookies.get('auth_token') or request.headers.get('Authorization', '').replace('Bearer ', '')
    
    if token and token in active_tokens:
        user_id = active_tokens[token]['user_id']
        del active_tokens[token]
        
        # Log the logout
        audit_db.log_user_logout(user_id, g.get('session_id', ''), request.remote_addr)
    
    response = make_response(jsonify({'message': 'Logged out successfully'}))
    response.delete_cookie('auth_token')
    
    return response


@app.route('/api/auth/me', methods=['GET'])
@token_required
def get_current_user():
    """Get current authenticated user"""
    user = g.current_user
    return jsonify({
        'user': {
            'user_id': user['user_id'],
            'email': user['email'],
            'full_name': user['full_name'],
            'organization': user['organization'],
            'role': user['role'],
            'created_at': user['created_at'],
            'last_login': user['last_login']
        }
    })


@app.route('/api/auth/change-password', methods=['POST'])
@token_required
def change_password():
    """Change user password"""
    data = request.get_json()
    
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    current_password = data.get('current_password', '')
    new_password = data.get('new_password', '')
    
    if not current_password or not new_password:
        return jsonify({'error': 'Current and new password are required'}), 400
    
    if len(new_password) < 8:
        return jsonify({'error': 'New password must be at least 8 characters'}), 400
    
    user = g.current_user
    
    # Verify current password
    if not check_password_hash(user.get('password_hash', ''), current_password):
        return jsonify({'error': 'Current password is incorrect'}), 401
    
    # Update password
    new_hash = generate_password_hash(new_password)
    with audit_db.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute('UPDATE users SET password_hash = ? WHERE user_id = ?', (new_hash, user['user_id']))
        conn.commit()
    
    return jsonify({'message': 'Password changed successfully'})


@app.route('/api/auth/check', methods=['GET'])
def check_auth():
    """Check if user is authenticated"""
    token = request.cookies.get('auth_token') or request.headers.get('Authorization', '').replace('Bearer ', '')
    
    if not token or token not in active_tokens:
        return jsonify({'authenticated': False})
    
    token_data = active_tokens[token]
    
    # Check expiration
    if datetime.now() - token_data['created_at'] > timedelta(hours=24):
        del active_tokens[token]
        return jsonify({'authenticated': False})
    
    user = audit_db.get_user_by_id(token_data['user_id'])
    if not user or not user.get('is_active'):
        return jsonify({'authenticated': False})
    
    return jsonify({
        'authenticated': True,
        'user': {
            'user_id': user['user_id'],
            'email': user['email'],
            'full_name': user['full_name'],
            'role': user['role']
        }
    })


@app.route('/api/dashboard', methods=['GET'])
def get_dashboard_data():
    """Get comprehensive dashboard data"""
    # Get user_id if logged in
    user_id = None
    token = request.cookies.get('auth_token')
    if token:
        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
            user_id = payload.get('user_id')
        except:
            pass
    
    data = audit_db.get_dashboard_data(user_id=user_id)
    return jsonify(data)


@app.route('/api/dashboard/reset', methods=['POST'])
@token_required
def reset_dashboard_data():
    """Reset all dashboard data for the current user"""
    user_id = g.current_user['user_id']
    
    try:
        result = audit_db.clear_user_data(user_id)
        return jsonify({
            'success': True,
            'message': 'Dashboard data has been reset successfully'
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


# ==================== CALENDAR API ENDPOINTS ====================

@app.route('/api/calendar', methods=['GET'])
def get_calendar_events():
    """Get calendar events"""
    filters = {
        'status': request.args.get('status'),
        'compliance_type': request.args.get('compliance_type'),
        'date_from': request.args.get('date_from'),
        'date_to': request.args.get('date_to')
    }
    filters = {k: v for k, v in filters.items() if v}
    
    events = audit_db.get_calendar_events(filters=filters)
    return jsonify(events)


@app.route('/api/calendar/upcoming', methods=['GET'])
def get_upcoming_events():
    """Get upcoming compliance events"""
    days = int(request.args.get('days', 30))
    events = audit_db.get_upcoming_events(days=days)
    return jsonify(events)


@app.route('/api/calendar', methods=['POST'])
def add_calendar_event():
    """Add a new calendar event"""
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    event_id = audit_db.add_calendar_event(
        title=data.get('title'),
        description=data.get('description'),
        event_type=data.get('event_type'),
        compliance_type=data.get('compliance_type'),
        due_date=data.get('due_date'),
        reminder_days=data.get('reminder_days', 7),
        assigned_to=data.get('assigned_to'),
        recurrence=data.get('recurrence'),
        notes=data.get('notes')
    )
    
    # Log the event creation
    session_id = get_or_create_session()
    audit_db.log_event(
        event_type='CALENDAR_EVENT',
        event_category='COMPLIANCE_MANAGEMENT',
        description=f'Calendar event created: {data.get("title")}',
        resource_type='calendar_event',
        resource_id=event_id,
        session_id=session_id,
        ip_address=request.remote_addr
    )
    
    return jsonify({'event_id': event_id, 'message': 'Event created successfully'}), 201


@app.route('/api/calendar/<event_id>/complete', methods=['POST'])
def complete_calendar_event(event_id):
    """Mark a calendar event as completed"""
    audit_db.complete_calendar_event(event_id)
    
    session_id = get_or_create_session()
    audit_db.log_event(
        event_type='CALENDAR_EVENT',
        event_category='COMPLIANCE_MANAGEMENT',
        description=f'Calendar event completed: {event_id}',
        resource_type='calendar_event',
        resource_id=event_id,
        action='complete',
        session_id=session_id,
        ip_address=request.remote_addr
    )
    
    return jsonify({'message': 'Event marked as completed'})


# ==================== BENCHMARK API ENDPOINTS ====================

@app.route('/api/benchmarks', methods=['GET'])
def get_benchmarks():
    """Get benchmark data"""
    industry = request.args.get('industry')
    compliance_type = request.args.get('compliance_type')
    
    benchmarks = audit_db.get_benchmarks(industry=industry, compliance_type=compliance_type)
    return jsonify(benchmarks)


@app.route('/api/benchmarks/compare', methods=['POST'])
def compare_with_benchmark():
    """Compare a score with industry benchmark"""
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    score = data.get('score')
    industry = data.get('industry')
    compliance_type = data.get('compliance_type')
    
    if score is None or not industry or not compliance_type:
        return jsonify({'error': 'Missing required fields: score, industry, compliance_type'}), 400
    
    comparison = audit_db.compare_with_benchmark(score, industry, compliance_type)
    if comparison:
        return jsonify(comparison)
    return jsonify({'error': 'No benchmark data available for the specified criteria'}), 404


@app.route('/api/benchmarks', methods=['POST'])
def add_benchmark():
    """Add benchmark data (admin only)"""
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    benchmark_id = audit_db.add_benchmark(
        industry=data.get('industry'),
        company_size=data.get('company_size'),
        compliance_type=data.get('compliance_type'),
        metric_name=data.get('metric_name'),
        metric_value=data.get('metric_value'),
        percentile_25=data.get('percentile_25'),
        percentile_50=data.get('percentile_50'),
        percentile_75=data.get('percentile_75'),
        sample_size=data.get('sample_size'),
        period=data.get('period'),
        source=data.get('source')
    )
    
    return jsonify({'benchmark_id': benchmark_id, 'message': 'Benchmark added successfully'}), 201


# ==================== SESSION API ENDPOINTS ====================

@app.route('/api/session', methods=['GET'])
def get_current_session():
    """Get current session info"""
    session_id = request.cookies.get('session_id')
    if session_id:
        session = audit_db.get_session(session_id)
        if session:
            return jsonify(session)
    return jsonify({'session_id': None})


# ==================== API INGEST ENDPOINTS ====================

field_mapping_config = None

def load_field_mapping():
    """Load field mapping configuration from JSON file"""
    global field_mapping_config
    mapping_path = os.path.join('config', 'field_mapping.json')
    if os.path.exists(mapping_path):
        with open(mapping_path, 'r') as f:
            field_mapping_config = json.load(f)
    return field_mapping_config

def get_mapped_field(field_name):
    """Get mapped field name using dot-notation for nested fields"""
    if field_mapping_config is None:
        load_field_mapping()
    
    mappings = field_mapping_config.get('field_mappings', {}) if field_mapping_config else {}
    mapped = mappings.get(field_name.lower())
    
    if mapped and '.' in mapped:
        return mapped.split('.')
    return mapped

def transform_data(data, prefix=None):
    """Recursively transform data using field mapping (supports nested fields)"""
    transformed = {}
    
    if isinstance(data, dict):
        for key, value in data.items():
            mapped = get_mapped_field(key)
            
            if mapped and isinstance(mapped, list):
                current = transformed
                for part in mapped[:-1]:
                    if part not in current:
                        current[part] = {}
                    current = current[part]
                current[mapped[-1]] = transform_data(value) if isinstance(value, (dict, list)) else value
            elif mapped:
                transformed[mapped] = transform_data(value) if isinstance(value, (dict, list)) else value
            else:
                transformed[key] = transform_data(value) if isinstance(value, (dict, list)) else value
    elif isinstance(data, list):
        return [transform_data(item) for item in data]
    else:
        return data
    
    return transformed


def api_key_required(f):
    """Decorator for API key authentication"""
    @wraps(f)
    def decorated(*args, **kwargs):
        api_key = request.headers.get('X-API-Key')
        
        if not api_key:
            return jsonify({'error': 'API key required', 'code': 'API_KEY_MISSING'}), 401
        
        allowed_keys = os.environ.get('API_KEYS', '').split(',')
        allowed_keys = [k.strip() for k in allowed_keys if k.strip()]
        
        if api_key not in allowed_keys:
            return jsonify({'error': 'Invalid API key', 'code': 'API_KEY_INVALID'}), 401
        
        return f(*args, **kwargs)
    return decorated


@app.route('/api/ingest', methods=['POST'])
# @api_key_required  # Temporarily disabled for testing
def ingest_data():
    """Receive data via API, transform using field mapping, return with compliance check options"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        transformed = transform_data(data)
        
        transformed_str = json.dumps(transformed, indent=2)
        
        response_data = {
            'message': 'Data received and transformed successfully',
            'transformed_data': transformed,
            'buttons': [
                {'label': 'Check SEBI Compliance', 'action': '/api/compliance/sebi'},
                {'label': 'Check DPDP Act Compliance', 'action': '/api/compliance/dpdp'}
            ]
        }
        
        return jsonify(response_data), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/compliance/sebi', methods=['POST'])
# @api_key_required  # Temporarily disabled for testing
def check_sebi_compliance_api():
    """Check SEBI compliance from received data"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        print(f"DEBUG API: Received SEBI data, type: {type(data)}", file=sys.stderr)
        if isinstance(data, list):
            print(f"DEBUG API: {len(data)} records", file=sys.stderr)
        elif isinstance(data, dict):
            print(f"DEBUG API: Data keys: {list(data.keys())}", file=sys.stderr)
        
        # Skip transformation for compliance checks to match direct file upload results
        result = check_sebi_compliance(data)
        
        return jsonify(result), 200
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


@app.route('/api/compliance/dpdp', methods=['POST'])
# @api_key_required  # Temporarily disabled for testing
def check_dpdp_compliance_api():
    """Check DPDP Act compliance from received data"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        print(f"DEBUG API: Received DPDP data, type: {type(data)}", file=sys.stderr)
        if isinstance(data, list):
            print(f"DEBUG API: {len(data)} records", file=sys.stderr)
        elif isinstance(data, dict):
            print(f"DEBUG API: Data keys: {list(data.keys())}", file=sys.stderr)
        
        # Skip transformation for compliance checks to match direct file upload results
        result = check_dpdp_compliance(data)
        
        print(f"DEBUG API: DPDP result keys: {list(result.keys())}", file=sys.stderr)
        print(f"DEBUG API: DPDP overall_score: {result.get('overall_score')}", file=sys.stderr)
        
        return jsonify(result), 200
        
    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({'error': str(e)}), 500


def check_sebi_compliance(data):
    """
    Check SEBI compliance from JSON data
    """
    try:
        import io
        import pandas as pd

        print(f"DEBUG check_sebi_compliance: input data type = {type(data)}")

        # Convert JSON data to DataFrame
        if isinstance(data, list):
            # First row contains column headers, use it as column names
            if len(data) > 0 and isinstance(data[0], dict):
                # Get the actual column names from the first row's VALUES
                column_names = list(data[0].values())
                # Create DataFrame from remaining rows (data[1:])
                df = pd.DataFrame(data[1:], columns=column_names)
                print(f"DEBUG check_sebi_compliance: using first row values as headers: {column_names[:10]}")
            else:
                df = pd.DataFrame(data)
        elif isinstance(data, dict):
            if 'data' in data:
                df = pd.DataFrame(data['data'])
            elif 'records' in data:
                df = pd.DataFrame(data['records'])
            else:
                df = pd.DataFrame([data])
        else:
            return {'error': 'Invalid data format'}

        # Apply the same column name cleaning as the direct CSV processing
        df.columns = [col.strip().lower() for col in df.columns]

        print(f"DEBUG check_sebi_compliance: created DataFrame with {len(df)} rows, columns: {list(df.columns)}")
        print(f"DEBUG check_sebi_compliance: sample data - first row: {df.iloc[0].to_dict() if len(df) > 0 else 'no data'}")
        print(f"DEBUG check_sebi_compliance: data types: {df.dtypes.to_dict()}")

        # Save to temporary CSV for checker
        csv_buffer = io.StringIO()
        df.to_csv(csv_buffer, index=False)
        csv_buffer.seek(0)

        # Save to temp file
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as tmp:
            tmp.write(csv_buffer.getvalue())
            tmp_path = tmp.name

        print(f"DEBUG check_sebi_compliance: temp file created at {tmp_path}")

        try:
            # Run SEBI compliance check
            result = sebi_checker.check_compliance(tmp_path)
            print(f"DEBUG check_sebi_compliance: result overall_score = {result.get('overall_score')}")
            print(f"DEBUG check_sebi_compliance: result keys: {list(result.keys())}")

            # Clean up NaN values for JSON serialization
            result = clean_nan_values(result)
            return result
        finally:
            import os
            os.remove(tmp_path)

    except Exception as e:
        import traceback
        traceback.print_exc()
        return {'error': str(e)}


def check_dpdp_compliance(data):
    """
    Check DPDP Act compliance from JSON data
    """
    try:
        import io
        import pandas as pd

        print(f"DEBUG check_dpdp_compliance: input data type = {type(data)}")

        # Convert JSON data to DataFrame
        if isinstance(data, list):
            print(f"DEBUG API DATA: raw data[0] = {data[0]}")
            print(f"DEBUG API DATA: data[0] type = {type(data[0])}")
            print(f"DEBUG API DATA: data[0].keys() = {list(data[0].keys()) if isinstance(data[0], dict) else 'not dict'}")
            print(f"DEBUG API DATA: data[0].values() = {list(data[0].values()) if isinstance(data[0], dict) else 'not dict'}")

            # First row contains column headers, use it as column names
            if len(data) > 0 and isinstance(data[0], dict):
                # Get the actual column names from the first row's VALUES
                column_names = list(data[0].values())
                # Create DataFrame from remaining rows (data[1:])
                df = pd.DataFrame(data[1:], columns=column_names)
                print(f"DEBUG check_dpdp_compliance: using first row values as headers: {column_names[:10]}")
                print(f"DEBUG check_dpdp_compliance: data[1:] sample = {data[1] if len(data) > 1 else 'no data[1]'}")
            else:
                df = pd.DataFrame(data)
        elif isinstance(data, dict):
            if 'data' in data:
                df = pd.DataFrame(data['data'])
            elif 'records' in data:
                df = pd.DataFrame(data['records'])
            else:
                df = pd.DataFrame([data])
        else:
            return {'error': 'Invalid data format'}

        # Apply the same column name cleaning as the direct CSV processing
        df.columns = [col.strip().lower() for col in df.columns]

        print(f"DEBUG check_dpdp_compliance: created DataFrame with {len(df)} rows, columns: {list(df.columns)}")
        print(f"DEBUG check_dpdp_compliance: sample data - first row: {df.iloc[0].to_dict() if len(df) > 0 else 'no data'}")
        print(f"DEBUG check_dpdp_compliance: data types: {df.dtypes.to_dict()}")

        # Save to temporary CSV for checker
        csv_buffer = io.StringIO()
        df.to_csv(csv_buffer, index=False)
        csv_buffer.seek(0)

        # Save to temp file
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False) as tmp:
            tmp.write(csv_buffer.getvalue())
            tmp_path = tmp.name

        print(f"DEBUG check_dpdp_compliance: temp file created at {tmp_path}")

        try:
            # Run DPDP compliance check
            result = checker.check_compliance(tmp_path)
            print(f"DEBUG check_dpdp_compliance: result overall_score = {result.get('overall_score')}")

            # Clean up NaN values for JSON serialization
            result = clean_nan_values(result)
            return result
        finally:
            import os
            os.remove(tmp_path)

    except Exception as e:
        import traceback
        traceback.print_exc()
        return {'error': str(e)}


import json
import urllib.request
import json as json_lib
import math

def clean_nan_values(obj):
    """Recursively replace NaN values with None for JSON serialization"""
    if isinstance(obj, dict):
        return {key: clean_nan_values(value) for key, value in obj.items()}
    elif isinstance(obj, list):
        return [clean_nan_values(item) for item in obj]
    elif isinstance(obj, float) and math.isnan(obj):
        return None
    else:
        return obj

# Proxy route to fetch data from external API (bypasses CORS)
@app.route('/api/proxy-fetch', methods=['POST'])
def proxy_fetch():
    """Proxy to fetch data from external API"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        api_url = data.get('url')
        
        if not api_url:
            return jsonify({'error': 'URL is required'}), 400
        
        # Make the request through the server using urllib
        req = urllib.request.Request(api_url, headers={'User-Agent': 'Mozilla/5.0'})
        
        with urllib.request.urlopen(req, timeout=30) as response:
            content = response.read().decode('utf-8')
            
            # Try to parse as JSON
            try:
                result = json_lib.loads(content)
            except:
                result = {'raw_data': content}
        
        return jsonify({
            'success': True,
            'data': result
        }), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    load_field_mapping()
    app.run(host='0.0.0.0', port=5000, debug=True)
