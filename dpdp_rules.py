"""
DPDP Act 2023 - Comprehensive Rules and Compliance Framework
Digital Personal Data Protection Act 2023 (India)

This module contains all rules, provisions, and compliance requirements
as per the Digital Personal Data Protection Act 2023 passed by the Government of India.
"""

# DPDP Act 2023 - Complete Rules Framework
DPDP_ACT_2023_RULES = {
    # ==========================================
    # SECTION 4: OBLIGATIONS OF DATA FIDUCIARY
    # ==========================================
    "data_fiduciary_obligations": {
        "lawful_processing": {
            "rule_id": "SEC-4(1)(a)",
            "description": "Personal data shall be processed only in a lawful manner",
            "compliance_check": "Verify processing has valid legal basis",
            "fields_required": ["legal_basis", "processing_purpose"],
            "severity": "critical"
        },
        "fair_processing": {
            "rule_id": "SEC-4(1)(b)",
            "description": "Personal data shall be processed only for the purpose for which it is collected",
            "compliance_check": "Verify purpose limitation is documented",
            "fields_required": ["processing_purpose", "purpose_specified"],
            "severity": "critical"
        },
        "purpose_limitation": {
            "rule_id": "SEC-4(1)(b)",
            "description": "Data cannot be used for purposes other than what was disclosed to the data principal",
            "compliance_check": "Check if purpose was disclosed and data used only for that purpose",
            "fields_required": ["purpose_disclosed", "purpose_consent"],
            "severity": "critical"
        },
        "data_minimization": {
            "rule_id": "SEC-4(2)",
            "description": "Only collect personal data that is necessary for the stated purpose",
            "compliance_check": "Verify collected data is necessary and relevant",
            "fields_required": ["data_necessary", "collection_minimized"],
            "severity": "high"
        },
        "accuracy": {
            "rule_id": "SEC-4(3)",
            "description": "Personal data processed must be accurate and kept up to date",
            "compliance_check": "Verify data accuracy mechanisms are in place",
            "fields_required": ["data_accuracy_verified", "last_verification_date"],
            "severity": "high"
        },
        "storage_limitation": {
            "rule_id": "SEC-4(4)",
            "description": "Personal data shall not be retained beyond the purpose for which it was collected",
            "compliance_check": "Verify retention period is defined and enforced",
            "fields_required": ["retention_period", "expiry_date", "deletion_policy"],
            "severity": "high"
        },
        "reasonable_security_safeguards": {
            "rule_id": "SEC-4(5)",
            "description": "Data fiduciary shall implement reasonable security safeguards",
            "compliance_check": "Verify security measures are implemented",
            "fields_required": ["encryption", "access_control", "security_measures"],
            "severity": "critical"
        },
        "deletion_notice": {
            "rule_id": "SEC-4(6)",
            "description": "Data fiduciary must delete personal data when purpose is fulfilled or retention period expires",
            "compliance_check": "Verify deletion mechanisms exist",
            "fields_required": ["deletion_policy", "auto_deletion"],
            "severity": "high"
        }
    },

    # ==========================================
    # SECTION 5: GROUNDS FOR PROCESSING
    # ==========================================
    "grounds_for_processing": {
        "consent": {
            "rule_id": "SEC-5(1)(a)",
            "description": "Processing with free, specific, informed, unconditional and unambiguous consent",
            "compliance_check": "Verify valid consent exists",
            "fields_required": ["consent_obtained", "consent_free", "consent_specific", "consent_informed"],
            "severity": "critical"
        },
        "legal_obligation": {
            "rule_id": "SEC-5(1)(b)",
            "description": "Processing necessary for compliance with law",
            "compliance_check": "Verify legal obligation exists",
            "fields_required": ["legal_obligation_type"],
            "severity": "high"
        },
        "employment": {
            "rule_id": "SEC-5(1)(c)",
            "description": "Processing necessary for employment purposes",
            "compliance_check": "Verify employment-related processing",
            "fields_required": ["employment_purpose"],
            "severity": "medium"
        },
        "vital_interests": {
            "rule_id": "SEC-5(1)(d)",
            "description": "Processing necessary to protect life or medical emergency",
            "compliance_check": "Verify vital interest justification",
            "fields_required": ["vital_interest_reason"],
            "severity": "medium"
        },
        "medical_treatment": {
            "rule_id": "SEC-5(1)(e)",
            "description": "Processing for medical diagnosis or treatment",
            "compliance_check": "Verify medical purpose documentation",
            "fields_required": ["medical_purpose", "medical_consent"],
            "severity": "high"
        },
        "public_interest": {
            "rule_id": "SEC-5(1)(f)",
            "description": "Processing for public interest, archiving, or research",
            "compliance_check": "Verify public interest justification",
            "fields_required": ["public_interest_reason"],
            "severity": "medium"
        }
    },

    # ==========================================
    # SECTION 6: CONSENT REQUIREMENTS
    # ==========================================
    "consent_requirements": {
        "free_consent": {
            "rule_id": "SEC-6(1)",
            "description": "Consent must be freely given, not coerced or bundled with other agreements",
            "compliance_check": "Verify consent is not mandatory for services",
            "fields_required": ["consent_free", "consent_not_bundled"],
            "severity": "critical"
        },
        "specific_consent": {
            "rule_id": "SEC-6(1)",
            "description": "Consent must be specific to each purpose of processing",
            "compliance_check": "Verify separate consent for each purpose",
            "fields_required": ["consent_specific", "purpose_specific_consent"],
            "severity": "critical"
        },
        "informed_consent": {
            "rule_id": "SEC-6(1)",
            "description": "Data principal must be informed about processing activities",
            "compliance_check": "Verify notice was provided",
            "fields_required": ["consent_informed", "notice_provided"],
            "severity": "critical"
        },
        "unambiguous_consent": {
            "rule_id": "SEC-6(1)",
            "description": "Consent must be clear affirmative action, not pre-ticked boxes",
            "compliance_check": "Verify consent mechanism is affirmative",
            "fields_required": ["consent_unambiguous", "affirmative_action"],
            "severity": "critical"
        },
        "withdrawable_consent": {
            "rule_id": "SEC-6(4)",
            "description": "Data principal has right to withdraw consent at any time",
            "compliance_check": "Verify withdrawal mechanism exists",
            "fields_required": ["consent_withdrawal_mechanism", "withdrawal_process"],
            "severity": "high"
        },
        "consent_manager": {
            "rule_id": "SEC-6(5)",
            "description": "Consent must be managed through registered consent manager",
            "compliance_check": "Verify consent manager registration",
            "fields_required": ["consent_manager_registered"],
            "severity": "high"
        }
    },

    # ==========================================
    # SECTION 7: NOTICE REQUIREMENTS
    # ==========================================
    "notice_requirements": {
        "identity_disclosure": {
            "rule_id": "SEC-7(1)(a)",
            "description": "Notice must disclose identity of data fiduciary",
            "compliance_check": "Verify fiduciary identity is disclosed",
            "fields_required": ["fiduciary_name", "fiduciary_contact"],
            "severity": "high"
        },
        "purpose_disclosure": {
            "rule_id": "SEC-7(1)(b)",
            "description": "Notice must describe purpose of processing",
            "compliance_check": "Verify purpose is clearly stated",
            "fields_required": ["processing_purpose", "purpose_description"],
            "severity": "critical"
        },
        "data_categories": {
            "rule_id": "SEC-7(1)(c)",
            "description": "Notice must describe categories of personal data processed",
            "compliance_check": "Verify data categories are listed",
            "fields_required": ["data_categories", "data_inventory"],
            "severity": "high"
        },
        "retention_period_notice": {
            "rule_id": "SEC-7(1)(d)",
            "description": "Notice must specify retention period",
            "compliance_check": "Verify retention period is disclosed",
            "fields_required": ["retention_period_disclosed"],
            "severity": "high"
        },
        "rights_disclosure": {
            "rule_id": "SEC-7(1)(e)",
            "description": "Notice must inform about rights of data principal",
            "compliance_check": "Verify rights are communicated",
            "fields_required": ["rights_disclosed", "rights_document"],
            "severity": "high"
        },
        "grievance_officer": {
            "rule_id": "SEC-7(1)(f)",
            "description": "Notice must provide grievance officer details",
            "compliance_check": "Verify grievance mechanism exists",
            "fields_required": ["grievance_officer", "grievance_contact"],
            "severity": "high"
        }
    },

    # ==========================================
    # SECTION 8: RIGHTS OF DATA PRINCIPAL
    # ==========================================
    "data_principal_rights": {
        "right_to_access": {
            "rule_id": "SEC-8(1)",
            "description": "Right to obtain summary of personal data being processed",
            "compliance_check": "Verify access mechanism exists",
            "fields_required": ["access_mechanism", "data_summary_available"],
            "severity": "high"
        },
        "right_to_correction": {
            "rule_id": "SEC-8(2)",
            "description": "Right to correct inaccurate or incomplete personal data",
            "compliance_check": "Verify correction mechanism exists",
            "fields_required": ["correction_mechanism", "data_correction_process"],
            "severity": "high"
        },
        "right_to_erasure": {
            "rule_id": "SEC-8(3)",
            "description": "Right to delete personal data when purpose is served",
            "compliance_check": "Verify erasure mechanism exists",
            "fields_required": ["erasure_mechanism", "deletion_on_request"],
            "severity": "high"
        },
        "right_to_portability": {
            "rule_id": "SEC-8(4)",
            "description": "Right to obtain personal data in machine-readable format",
            "compliance_check": "Verify portability mechanism exists",
            "fields_required": ["portability_mechanism", "data_export_available"],
            "severity": "medium"
        },
        "right_to_nominate": {
            "rule_id": "SEC-8(5)",
            "description": "Right to nominate another person to exercise rights in case of death/incapacity",
            "compliance_check": "Verify nomination facility exists",
            "fields_required": ["nomination_facility", "nominee_option"],
            "severity": "medium"
        }
    },

    # ==========================================
    # SECTION 9: SENSITIVE PERSONAL DATA
    # ==========================================
    "sensitive_personal_data": {
        "categories": {
            "rule_id": "SEC-9(1)",
            "description": "Sensitive personal data includes: health, genetic, biometric, financial, caste, tribe, religious/political beliefs, etc.",
            "compliance_check": "Identify sensitive data categories in dataset",
            "fields_required": ["sensitive_data_identified", "sensitive_categories"],
            "severity": "critical"
        },
        "additional_safeguards": {
            "rule_id": "SEC-9(2)",
            "description": "Additional safeguards required for sensitive personal data",
            "compliance_check": "Verify enhanced security for sensitive data",
            "fields_required": ["sensitive_data_encryption", "access_restriction"],
            "severity": "critical"
        },
        "explicit_consent": {
            "rule_id": "SEC-9(3)",
            "description": "Explicit consent required for processing sensitive personal data",
            "compliance_check": "Verify explicit consent for sensitive data",
            "fields_required": ["explicit_consent_sensitive"],
            "severity": "critical"
        }
    },

    # ==========================================
    # SECTION 10: CHILDREN'S DATA
    # ==========================================
    "children_data": {
        "verifiable_parental_consent": {
            "rule_id": "SEC-10(1)",
            "description": "Verifiable parental consent required for processing children's data",
            "compliance_check": "Verify parental consent mechanism for minors",
            "fields_required": ["parental_consent", "age_verification"],
            "severity": "critical"
        },
        "no_tracking": {
            "rule_id": "SEC-10(2)",
            "description": "No tracking or behavioral monitoring of children",
            "compliance_check": "Verify no tracking of children's data",
            "fields_required": ["no_child_tracking", "behavioral_monitoring_disabled"],
            "severity": "critical"
        },
        "no_harmful_content": {
            "rule_id": "SEC-10(3)",
            "description": "No processing that may cause harm to children",
            "compliance_check": "Verify child safety measures",
            "fields_required": ["child_safety_measures"],
            "severity": "critical"
        }
    },

    # ==========================================
    # SECTION 11: CROSS-BORDER TRANSFER
    # ==========================================
    "cross_border_transfer": {
        "permitted_countries": {
            "rule_id": "SEC-11(1)",
            "description": "Personal data can be transferred only to countries not restricted by government",
            "compliance_check": "Verify transfer destination is permitted",
            "fields_required": ["transfer_destination", "country_permitted"],
            "severity": "critical"
        },
        "adequacy_check": {
            "rule_id": "SEC-11(2)",
            "description": "Recipient country must have adequate data protection laws",
            "compliance_check": "Verify adequacy of destination country's laws",
            "fields_required": ["destination_protection_adequate"],
            "severity": "high"
        },
        "contractual_safeguards": {
            "rule_id": "SEC-11(3)",
            "description": "Appropriate contractual safeguards for cross-border transfer",
            "compliance_check": "Verify transfer agreements exist",
            "fields_required": ["transfer_agreement", "standard_contractual_clauses"],
            "severity": "high"
        }
    },

    # ==========================================
    # SECTION 12: DATA PROTECTION OFFICER
    # ==========================================
    "data_protection_officer": {
        "appointment": {
            "rule_id": "SEC-12(1)",
            "description": "Significant data fiduciaries must appoint Data Protection Officer",
            "compliance_check": "Verify DPO appointment",
            "fields_required": ["data_protection_officer", "dpo_appointed"],
            "severity": "critical"
        },
        "qualification": {
            "rule_id": "SEC-12(2)",
            "description": "DPO must have appropriate qualifications and experience",
            "compliance_check": "Verify DPO qualifications",
            "fields_required": ["dpo_qualification", "dpo_experience"],
            "severity": "high"
        },
        "contact_publishing": {
            "rule_id": "SEC-12(3)",
            "description": "DPO contact details must be published",
            "compliance_check": "Verify DPO contact is accessible",
            "fields_required": ["dpo_contact_published", "dpo_contact"],
            "severity": "high"
        }
    },

    # ==========================================
    # SECTION 13: DATA AUDIT
    # ==========================================
    "data_audit": {
        "annual_audit": {
            "rule_id": "SEC-13(1)",
            "description": "Significant data fiduciaries must conduct annual data audit",
            "compliance_check": "Verify annual audit is conducted",
            "fields_required": ["annual_audit", "last_audit_date"],
            "severity": "high"
        },
        "independent_auditor": {
            "rule_id": "SEC-13(2)",
            "description": "Audit must be conducted by independent auditor",
            "compliance_check": "Verify auditor independence",
            "fields_required": ["independent_auditor", "auditor_details"],
            "severity": "high"
        }
    },

    # ==========================================
    # SECTION 14: DATA BREACH NOTIFICATION
    # ==========================================
    "data_breach": {
        "notification_to_board": {
            "rule_id": "SEC-14(1)",
            "description": "Data fiduciary must notify Data Protection Board of breach within 72 hours",
            "compliance_check": "Verify breach notification process",
            "fields_required": ["breach_notification_process", "notification_timeline"],
            "severity": "critical"
        },
        "notification_to_principal": {
            "rule_id": "SEC-14(2)",
            "description": "Affected data principals must be informed of breach",
            "compliance_check": "Verify principal notification mechanism",
            "fields_required": ["principal_notification_process"],
            "severity": "critical"
        },
        "breach_records": {
            "rule_id": "SEC-14(3)",
            "description": "Maintain records of all data breaches",
            "compliance_check": "Verify breach logging exists",
            "fields_required": ["breach_log", "breach_records"],
            "severity": "high"
        }
    },

    # ==========================================
    # SECTION 15: GRIEVANCE REDRESSAL
    # ==========================================
    "grievance_redressal": {
        "grievance_officer": {
            "rule_id": "SEC-15(1)",
            "description": "Data fiduciary must appoint grievance officer",
            "compliance_check": "Verify grievance officer appointment",
            "fields_required": ["grievance_officer", "grievance_officer_contact"],
            "severity": "high"
        },
        "response_timeline": {
            "rule_id": "SEC-15(2)",
            "description": "Grievance must be acknowledged within 48 hours and resolved within 30 days",
            "compliance_check": "Verify grievance response timeline",
            "fields_required": ["grievance_response_time", "grievance_resolution_time"],
            "severity": "high"
        }
    },

    # ==========================================
    # SECTION 16: EXEMPTIONS
    # ==========================================
    "exemptions": {
        "national_security": {
            "rule_id": "SEC-16(1)(a)",
            "description": "Exemption for sovereignty, integrity, and security of India",
            "compliance_check": "Verify exemption applicability",
            "fields_required": ["national_security_exemption"],
            "severity": "low"
        },
        "prevention_of_offence": {
            "rule_id": "SEC-16(1)(b)",
            "description": "Exemption for prevention, detection, investigation of offences",
            "compliance_check": "Verify law enforcement exemption",
            "fields_required": ["law_enforcement_exemption"],
            "severity": "low"
        },
        "judicial_proceedings": {
            "rule_id": "SEC-16(1)(c)",
            "description": "Exemption for judicial proceedings",
            "compliance_check": "Verify judicial exemption",
            "fields_required": ["judicial_exemption"],
            "severity": "low"
        },
        "personal_domestic": {
            "rule_id": "SEC-16(1)(d)",
            "description": "Exemption for personal or domestic purposes",
            "compliance_check": "Verify personal use exemption",
            "fields_required": ["personal_use_exemption"],
            "severity": "low"
        }
    },

    # ==========================================
    # SECTION 17: PENALTIES
    # ==========================================
    "penalties": {
        "consent_violation": {
            "rule_id": "SEC-17(1)(a)",
            "description": "Penalty up to ₹250 crore for consent violations",
            "compliance_check": "Verify consent compliance",
            "max_penalty": "250 crore INR",
            "severity": "critical"
        },
        "security_violation": {
            "rule_id": "SEC-17(1)(b)",
            "description": "Penalty up to ₹200 crore for security safeguard violations",
            "compliance_check": "Verify security compliance",
            "max_penalty": "200 crore INR",
            "severity": "critical"
        },
        "breach_notification_failure": {
            "rule_id": "SEC-17(1)(c)",
            "description": "Penalty up to ₹200 crore for breach notification failure",
            "compliance_check": "Verify breach notification compliance",
            "max_penalty": "200 crore INR",
            "severity": "critical"
        },
        "children_data_violation": {
            "rule_id": "SEC-17(1)(d)",
            "description": "Penalty up to ₹200 crore for children's data violations",
            "compliance_check": "Verify children's data protection",
            "max_penalty": "200 crore INR",
            "severity": "critical"
        },
        "cross_border_violation": {
            "rule_id": "SEC-17(1)(e)",
            "description": "Penalty up to ₹250 crore for cross-border transfer violations",
            "compliance_check": "Verify cross-border compliance",
            "max_penalty": "250 crore INR",
            "severity": "critical"
        },
        "general_violation": {
            "rule_id": "SEC-17(1)(f)",
            "description": "Penalty up to ₹50 crore for other violations",
            "compliance_check": "Verify general compliance",
            "max_penalty": "50 crore INR",
            "severity": "high"
        }
    }
}

# Sensitive Personal Data Categories as per DPDP Act 2023
SENSITIVE_DATA_CATEGORIES = {
    "health_data": {
        "description": "Health and medical information",
        "keywords": ["health", "medical", "disease", "condition", "diagnosis", "treatment", "medication", "hospital", "patient", "blood", "disability"],
        "severity": "critical"
    },
    "genetic_data": {
        "description": "Genetic and hereditary information",
        "keywords": ["genetic", "dna", "gene", "hereditary", "chromosome", "genomic"],
        "severity": "critical"
    },
    "biometric_data": {
        "description": "Biometric identification data",
        "keywords": ["biometric", "fingerprint", "iris", "retina", "face_id", "voice", "palm", "facial_recognition"],
        "severity": "critical"
    },
    "financial_data": {
        "description": "Financial and banking information",
        "keywords": ["bank", "account", "credit_card", "debit_card", "ifsc", "micr", "pan", "aadhaar", "salary", "income", "loan", "emi", "investment", "insurance", "financial"],
        "severity": "critical"
    },
    "caste_tribe": {
        "description": "Caste and tribe information",
        "keywords": ["caste", "tribe", "sc", "st", "obc", "general", "category", "community"],
        "severity": "high"
    },
    "religious_beliefs": {
        "description": "Religious and philosophical beliefs",
        "keywords": ["religion", "religious", "faith", "belief", "worship", "temple", "mosque", "church", "gurdwara"],
        "severity": "high"
    },
    "political_opinion": {
        "description": "Political opinions and affiliations",
        "keywords": ["political", "party", "vote", "election", "ideology", "affiliation"],
        "severity": "high"
    },
    "sexual_orientation": {
        "description": "Sexual orientation and preferences",
        "keywords": ["sexual", "orientation", "gender_identity", "lgbt", "transgender"],
        "severity": "critical"
    },
    "password_credentials": {
        "description": "Passwords and authentication credentials",
        "keywords": ["password", "pin", "otp", "secret", "credential", "token", "api_key"],
        "severity": "critical"
    }
}

# Personal Data Identifiers
PERSONAL_DATA_IDENTIFIERS = {
    "direct_identifiers": {
        "description": "Data that directly identifies an individual",
        "keywords": [
            "name", "email", "phone", "mobile", "address", "aadhaar", "pan", 
            "passport", "voter_id", "driving_license", "customer_id", "employee_id",
            "user_id", "account_number", "date_of_birth", "dob", "photo", "signature"
        ]
    },
    "indirect_identifiers": {
        "description": "Data that can identify an individual when combined",
        "keywords": [
            "age", "gender", "city", "state", "pincode", "company", "designation",
            "department", "joining_date", "education", "qualification"
        ]
    },
    "quasi_identifiers": {
        "description": "Data that can lead to identification through linkage",
        "keywords": [
            "ip_address", "device_id", "mac_address", "imei", "location", "coordinates",
            "browser_fingerprint", "cookie"
        ]
    }
}

# Compliance Scoring Weights
COMPLIANCE_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 10,
    "low": 5
}

def get_all_required_fields():
    """Get all required fields for DPDP compliance"""
    all_fields = set()
    for category, rules in DPDP_ACT_2023_RULES.items():
        for rule_name, rule_details in rules.items():
            if "fields_required" in rule_details:
                all_fields.update(rule_details["fields_required"])
    return list(all_fields)

def get_rule_by_id(rule_id):
    """Get rule details by rule ID"""
    for category, rules in DPDP_ACT_2023_RULES.items():
        for rule_name, rule_details in rules.items():
            if rule_details.get("rule_id") == rule_id:
                return {
                    "category": category,
                    "rule_name": rule_name,
                    "details": rule_details
                }
    return None

def get_rules_by_severity(severity):
    """Get all rules of a specific severity"""
    result = []
    for category, rules in DPDP_ACT_2023_RULES.items():
        for rule_name, rule_details in rules.items():
            if rule_details.get("severity") == severity:
                result.append({
                    "category": category,
                    "rule_name": rule_name,
                    "details": rule_details
                })
    return result
