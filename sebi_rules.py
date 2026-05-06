"""
SEBI Compliance Rules Framework
Securities and Exchange Board of India - ICDR & LODR Regulations

This module contains all rules, provisions, and compliance requirements
for companies seeking listing on Indian stock exchanges as per SEBI regulations.
"""

# SEBI ICDR Regulations, 2018 - Issue of Capital and Disclosure Requirements
SEBI_ICDR_RULES = {
    # ==========================================
    # PART A: ELIGIBILITY REQUIREMENTS
    # ==========================================
    "eligibility_requirements": {
        "track_record": {
            "rule_id": "ICDR-R1(1)",
            "description": "Company must have track record of profitability for at least 3 years",
            "compliance_check": "Check net profit for preceding 3 financial years",
            "fields_required": ["net_profit_y1", "net_profit_y2", "net_profit_y3"],
            "threshold": "Positive net profit in at least 3 years",
            "severity": "critical",
            "regulation": "Regulation 1(1) of ICDR"
        },
        "net_worth": {
            "rule_id": "ICDR-R1(2)",
            "description": "Company must have positive net worth in preceding 3 years",
            "compliance_check": "Verify net worth is positive",
            "fields_required": ["net_worth_y1", "net_worth_y2", "net_worth_y3"],
            "threshold": "Positive net worth",
            "severity": "critical",
            "regulation": "Regulation 1(2) of ICDR"
        },
        "net_tangible_assets": {
            "rule_id": "ICDR-R1(3)",
            "description": "Net tangible assets must be at least Rs. 3 crore",
            "compliance_check": "Calculate net tangible assets",
            "fields_required": ["tangible_assets", "intangible_assets", "total_assets"],
            "threshold": ">= Rs. 3 crore",
            "severity": "high",
            "regulation": "Regulation 1(3) of ICDR"
        },
        "minimum_issue_size": {
            "rule_id": "ICDR-R2",
            "description": "Minimum public issue size must be Rs. 10 crore",
            "compliance_check": "Verify issue size",
            "fields_required": ["issue_size", "public_issue_amount"],
            "threshold": ">= Rs. 10 crore",
            "severity": "high",
            "regulation": "Regulation 2 of ICDR"
        },
        "minimum_issued_capital": {
            "rule_id": "ICDR-R3",
            "description": "Minimum issued capital must be Rs. 10 crore for mainboard IPO",
            "compliance_check": "Verify issued capital",
            "fields_required": ["issued_capital", "share_capital"],
            "threshold": ">= Rs. 10 crore (mainboard), >= Rs. 1 crore (SME)",
            "severity": "high",
            "regulation": "Regulation 3 of ICDR"
        }
    },

    # ==========================================
    # PART B: FINANCIAL DISCLOSURES
    # ==========================================
    "financial_disclosures": {
        "balance_sheet": {
            "rule_id": "ICDR-SCH-I",
            "description": "Balance sheet for last 3-5 years must be disclosed",
            "compliance_check": "Verify balance sheet data availability",
            "fields_required": ["total_assets", "total_liabilities", "shareholders_equity"],
            "period": "3-5 years",
            "severity": "critical",
            "regulation": "Schedule I of ICDR"
        },
        "profit_loss_statement": {
            "rule_id": "ICDR-SCH-II",
            "description": "Profit and Loss statement for last 3-5 years",
            "compliance_check": "Verify P&L data availability",
            "fields_required": ["total_revenue", "total_expenses", "net_profit", "eps"],
            "period": "3-5 years",
            "severity": "critical",
            "regulation": "Schedule II of ICDR"
        },
        "cash_flow_statement": {
            "rule_id": "ICDR-SCH-III",
            "description": "Cash flow statement for last 3-5 years",
            "compliance_check": "Verify cash flow data",
            "fields_required": ["operating_cash_flow", "investing_cash_flow", "financing_cash_flow"],
            "period": "3-5 years",
            "severity": "high",
            "regulation": "Schedule III of ICDR"
        },
        "financial_ratios": {
            "rule_id": "ICDR-SCH-IV",
            "description": "Key financial ratios must be disclosed",
            "compliance_check": "Calculate and verify financial ratios",
            "fields_required": ["pe_ratio", "debt_equity_ratio", "current_ratio", "roe", "ronw"],
            "severity": "high",
            "regulation": "Schedule IV of ICDR"
        },
        "contingent_liabilities": {
            "rule_id": "ICDR-SCH-V",
            "description": "All contingent liabilities must be disclosed",
            "compliance_check": "Verify contingent liability disclosure",
            "fields_required": ["contingent_liabilities", "guarantees_given", "claims_against_company"],
            "severity": "high",
            "regulation": "Schedule V of ICDR"
        },
        "related_party_transactions": {
            "rule_id": "ICDR-SCH-VI",
            "description": "Related party transactions must be disclosed",
            "compliance_check": "Verify RPT disclosure",
            "fields_required": ["related_party_transactions", "rpt_amount", "rpt_nature"],
            "severity": "high",
            "regulation": "Schedule VI of ICDR"
        }
    },

    # ==========================================
    # PART C: CAPITAL STRUCTURE
    # ==========================================
    "capital_structure": {
        "promoter_contribution": {
            "rule_id": "ICDR-R4(1)",
            "description": "Promoters must contribute at least 20% of post-issue capital",
            "compliance_check": "Calculate promoter contribution percentage",
            "fields_required": ["promoter_shares", "post_issue_capital", "promoter_contribution_pct"],
            "threshold": ">= 20%",
            "severity": "critical",
            "regulation": "Regulation 4(1) of ICDR"
        },
        "promoter_lock_in": {
            "rule_id": "ICDR-R4(2)",
            "description": "Minimum promoter contribution locked in for 3 years",
            "compliance_check": "Verify lock-in agreement",
            "fields_required": ["lock_in_period", "locked_shares", "lock_in_agreement"],
            "threshold": "3 years for minimum contribution, 1 year for excess",
            "severity": "high",
            "regulation": "Regulation 4(2) of ICDR"
        },
        "minimum_public_shareholding": {
            "rule_id": "ICDR-R5",
            "description": "Minimum 25% public shareholding required post-IPO",
            "compliance_check": "Calculate public shareholding percentage",
            "fields_required": ["public_shares", "total_shares", "public_shareholding_pct"],
            "threshold": ">= 25%",
            "severity": "critical",
            "regulation": "Regulation 5 of ICDR"
        },
        "share_application_amount": {
            "rule_id": "ICDR-R6",
            "description": "Minimum application amount Rs. 10,000-15,000 for retail",
            "compliance_check": "Verify lot size and application amount",
            "fields_required": ["lot_size", "application_amount", "face_value"],
            "threshold": "Rs. 10,000-15,000",
            "severity": "medium",
            "regulation": "Regulation 6 of ICDR"
        }
    },

    # ==========================================
    # PART D: USE OF PROCEEDS
    # ==========================================
    "use_of_proceeds": {
        "proceeds_disclosure": {
            "rule_id": "ICDR-R7",
            "description": "Detailed disclosure of use of issue proceeds required",
            "compliance_check": "Verify proceeds utilization plan",
            "fields_required": ["issue_proceeds", "proceeds_utilization", "proceeds_percentage"],
            "severity": "critical",
            "regulation": "Regulation 7 of ICDR"
        },
        "monitoring_agency": {
            "rule_id": "ICDR-R8",
            "description": "Monitoring agency required if proceeds > Rs. 100 crore",
            "compliance_check": "Verify monitoring agency appointment",
            "fields_required": ["monitoring_agency", "proceeds_amount", "monitoring_agreement"],
            "threshold": "> Rs. 100 crore",
            "severity": "high",
            "regulation": "Regulation 8 of ICDR"
        }
    }
}

# SEBI LODR Regulations, 2015 - Listing Obligations and Disclosure Requirements
SEBI_LODR_RULES = {
    # ==========================================
    # PART A: BOARD COMPOSITION
    # ==========================================
    "board_composition": {
        "board_size": {
            "rule_id": "LODR-R13(1)",
            "description": "Board must have optimum combination of executive and non-executive directors",
            "compliance_check": "Verify board composition",
            "fields_required": ["board_size", "executive_directors", "non_executive_directors"],
            "threshold": "At least 50% non-executive directors",
            "severity": "critical",
            "regulation": "Regulation 13(1) of LODR"
        },
        "independent_directors": {
            "rule_id": "LODR-R13(2)",
            "description": "Required number of independent directors based on chairman status",
            "compliance_check": "Calculate independent director ratio",
            "fields_required": ["independent_directors", "chairman_type", "total_directors"],
            "threshold": "50% if executive chairman, 33% if non-executive chairman",
            "severity": "critical",
            "regulation": "Regulation 13(2) of LODR"
        },
        "women_director": {
            "rule_id": "LODR-R13(3)",
            "description": "At least one woman director mandatory",
            "compliance_check": "Verify women director presence",
            "fields_required": ["women_directors", "women_director_count"],
            "threshold": ">= 1",
            "severity": "critical",
            "regulation": "Regulation 13(3) of LODR"
        },
        "separate_chairman_ceo": {
            "rule_id": "LODR-R13(4)",
            "description": "Separate positions for Chairman and CEO/MD recommended",
            "compliance_check": "Verify separation of positions",
            "fields_required": ["chairman_name", "ceo_name", "md_name", "positions_separated"],
            "severity": "medium",
            "regulation": "Regulation 13(4) of LODR"
        }
    },

    # ==========================================
    # PART B: BOARD COMMITTEES
    # ==========================================
    "board_committees": {
        "audit_committee": {
            "rule_id": "LODR-R18",
            "description": "Audit committee mandatory with specific composition",
            "compliance_check": "Verify audit committee existence and composition",
            "fields_required": ["audit_committee_exists", "audit_committee_members", "audit_committee_independent"],
            "threshold": "3 members, 2/3 independent, chair independent",
            "severity": "critical",
            "regulation": "Regulation 18 of LODR"
        },
        "nomination_remuneration_committee": {
            "rule_id": "LODR-R19",
            "description": "Nomination and Remuneration Committee mandatory",
            "compliance_check": "Verify NRC existence",
            "fields_required": ["nrc_exists", "nrc_members", "nrc_chair_independent"],
            "threshold": "3 members, chair independent",
            "severity": "high",
            "regulation": "Regulation 19 of LODR"
        },
        "stakeholder_relationship_committee": {
            "rule_id": "LODR-R20",
            "description": "Stakeholder Relationship Committee mandatory",
            "compliance_check": "Verify SRC existence",
            "fields_required": ["src_exists", "src_members", "src_chair_non_executive"],
            "threshold": "Non-executive chairman",
            "severity": "high",
            "regulation": "Regulation 20 of LODR"
        },
        "risk_management_committee": {
            "rule_id": "LODR-R21",
            "description": "Risk Management Committee required for companies with turnover > Rs. 100 crore",
            "compliance_check": "Verify RMC based on turnover",
            "fields_required": ["rmc_exists", "annual_turnover", "rmc_members"],
            "threshold": "Required if turnover > Rs. 100 crore",
            "severity": "high",
            "regulation": "Regulation 21 of LODR"
        },
        "csr_committee": {
            "rule_id": "LODR-R21A",
            "description": "CSR Committee required based on thresholds",
            "compliance_check": "Verify CSR committee based on net worth/turnover/profit",
            "fields_required": ["csr_committee_exists", "net_worth_csr", "turnover_csr", "profit_csr"],
            "threshold": "Net worth > Rs. 500 crore OR Turnover > Rs. 1000 crore OR Profit > Rs. 5 crore",
            "severity": "high",
            "regulation": "Regulation 21A of LODR"
        }
    },

    # ==========================================
    # PART C: DISCLOSURE REQUIREMENTS
    # ==========================================
    "disclosure_requirements": {
        "quarterly_results": {
            "rule_id": "LODR-R33",
            "description": "Quarterly financial results must be disclosed",
            "compliance_check": "Verify quarterly result filing",
            "fields_required": ["quarterly_results_filed", "filing_timelines_met"],
            "severity": "critical",
            "regulation": "Regulation 33 of LODR"
        },
        "shareholding_pattern": {
            "rule_id": "LODR-R31",
            "description": "Quarterly shareholding pattern disclosure required",
            "compliance_check": "Verify shareholding pattern filing",
            "fields_required": ["shareholding_pattern_filed", "promoter_holding_disclosed", "public_holding_disclosed"],
            "severity": "high",
            "regulation": "Regulation 31 of LODR"
        },
        "related_party_disclosure": {
            "rule_id": "LODR-R23",
            "description": "Related party transactions must be disclosed quarterly",
            "compliance_check": "Verify RPT disclosure",
            "fields_required": ["rpt_disclosed", "rpt_audit_committee_approval", "rpt_shareholder_approval"],
            "severity": "high",
            "regulation": "Regulation 23 of LODR"
        },
        "corporate_governance_report": {
            "rule_id": "LODR-R27",
            "description": "Semi-annual corporate governance report required",
            "compliance_check": "Verify CG report filing",
            "fields_required": ["cg_report_filed", "cg_compliance_score"],
            "severity": "high",
            "regulation": "Regulation 27 of LODR"
        },
        "annual_report": {
            "rule_id": "LODR-R34",
            "description": "Annual report must be disclosed within timelines",
            "compliance_check": "Verify annual report filing",
            "fields_required": ["annual_report_filed", "annual_report_timeline"],
            "severity": "high",
            "regulation": "Regulation 34 of LODR"
        }
    },

    # ==========================================
    # PART D: AUDIT REQUIREMENTS
    # ==========================================
    "audit_requirements": {
        "statutory_audit": {
            "rule_id": "LODR-R33(3)",
            "description": "Statutory audit by qualified auditors required",
            "compliance_check": "Verify statutory audit completion",
            "fields_required": ["statutory_audit_completed", "audit_report_clean", "auditor_qualified"],
            "severity": "critical",
            "regulation": "Regulation 33(3) of LODR"
        },
        "secretarial_audit": {
            "rule_id": "LODR-R24A",
            "description": "Secretarial audit by practicing company secretary required",
            "compliance_check": "Verify secretarial audit",
            "fields_required": ["secretarial_audit_completed", "secretarial_audit_report", "pcs_appointed"],
            "severity": "high",
            "regulation": "Regulation 24A of LODR"
        },
        "internal_audit": {
            "rule_id": "LODR-R24",
            "description": "Internal audit function mandatory for specified companies",
            "compliance_check": "Verify internal audit setup",
            "fields_required": ["internal_audit_exists", "internal_auditor_appointed", "internal_audit_frequency"],
            "severity": "high",
            "regulation": "Regulation 24 of LODR"
        },
        "cost_audit": {
            "rule_id": "LODR-R24B",
            "description": "Cost audit required for specified industries",
            "compliance_check": "Verify cost audit applicability and completion",
            "fields_required": ["cost_audit_applicable", "cost_audit_completed", "cost_auditor_appointed"],
            "severity": "medium",
            "regulation": "Regulation 24B of LODR"
        }
    },

    # ==========================================
    # PART E: LEGAL AND REGULATORY
    # ==========================================
    "legal_requirements": {
        "litigation_disclosure": {
            "rule_id": "ICDR-SCH-VII",
            "description": "All material litigation must be disclosed",
            "compliance_check": "Verify litigation disclosure",
            "fields_required": ["litigation_disclosed", "criminal_cases", "civil_cases", "tax_disputes"],
            "severity": "critical",
            "regulation": "Schedule VII of ICDR"
        },
        "regulatory_actions": {
            "rule_id": "LODR-R32",
            "description": "Any regulatory actions by SEBI/RBI/other regulators must be disclosed",
            "compliance_check": "Verify regulatory action disclosure",
            "fields_required": ["regulatory_actions_disclosed", "sebi_actions", "rbi_actions"],
            "severity": "critical",
            "regulation": "Regulation 32 of LODR"
        },
        "statutory_dues": {
            "rule_id": "ICDR-SCH-VIII",
            "description": "Statutory dues status must be disclosed",
            "compliance_check": "Verify statutory dues payment",
            "fields_required": ["statutory_dues_paid", "outstanding_dues", "disputed_dues"],
            "severity": "high",
            "regulation": "Schedule VIII of ICDR"
        },
        "roc_filings": {
            "rule_id": "LODR-R34(2)",
            "description": "All ROC filings must be up to date",
            "compliance_check": "Verify ROC filing status",
            "fields_required": ["roc_filings_updated", "aoc4_filed", "mgt7_filed"],
            "severity": "high",
            "regulation": "Regulation 34(2) of LODR"
        }
    },

    # ==========================================
    # PART F: MATERIAL DOCUMENTS
    # ==========================================
    "material_documents": {
        "constitutional_documents": {
            "rule_id": "ICDR-DOC-1",
            "description": "MOA and AOA must be disclosed",
            "compliance_check": "Verify constitutional documents",
            "fields_required": ["moa_available", "aoa_available", "moa_amendments"],
            "severity": "high",
            "regulation": "ICDR Document Requirements"
        },
        "material_contracts": {
            "rule_id": "ICDR-DOC-2",
            "description": "Material contracts must be disclosed",
            "compliance_check": "Verify material contract disclosure",
            "fields_required": ["material_contracts_disclosed", "sha_disclosed", "jv_agreements"],
            "severity": "high",
            "regulation": "ICDR Document Requirements"
        },
        "property_documents": {
            "rule_id": "ICDR-DOC-3",
            "description": "Title deeds of material properties must be disclosed",
            "compliance_check": "Verify property documents",
            "fields_required": ["title_deeds_available", "lease_agreements", "property_encumbrances"],
            "severity": "medium",
            "regulation": "ICDR Document Requirements"
        },
        "ip_rights": {
            "rule_id": "ICDR-DOC-4",
            "description": "Intellectual property rights must be disclosed",
            "compliance_check": "Verify IP disclosure",
            "fields_required": ["trademarks_registered", "patents_held", "copyrights_held"],
            "severity": "medium",
            "regulation": "ICDR Document Requirements"
        }
    }
}

# SEBI Penalties and Consequences
SEBI_PENALTIES = {
    "disclosure_violations": {
        "penalty_id": "PEN-1",
        "description": "Failure to make required disclosures",
        "max_penalty": "Rs. 1 crore + Rs. 1 lakh per day",
        "severity": "critical"
    },
    "corporate_governance_violations": {
        "penalty_id": "PEN-2",
        "description": "Non-compliance with corporate governance norms",
        "max_penalty": "Rs. 5 crore",
        "severity": "critical"
    },
    "mps_non_compliance": {
        "penalty_id": "PEN-3",
        "description": "Failure to maintain minimum public shareholding",
        "max_penalty": "Daily penalty + promoter disqualification",
        "severity": "critical"
    },
    "false_statements": {
        "penalty_id": "PEN-4",
        "description": "Making false or misleading statements in offer documents",
        "max_penalty": "Criminal prosecution + imprisonment up to 10 years",
        "severity": "critical"
    },
    "insider_trading": {
        "penalty_id": "PEN-5",
        "description": "Insider trading violations",
        "max_penalty": "Rs. 25 crore or 3x profit made",
        "severity": "critical"
    }
}

# Compliance Weights for Scoring
SEBI_COMPLIANCE_WEIGHTS = {
    "eligibility_requirements": 15,
    "financial_disclosures": 15,
    "capital_structure": 12,
    "board_composition": 12,
    "board_committees": 10,
    "disclosure_requirements": 10,
    "audit_requirements": 8,
    "legal_requirements": 8,
    "use_of_proceeds": 5,
    "material_documents": 5
}

# Sensitive Financial Data Categories
FINANCIAL_DATA_CATEGORIES = {
    "revenue_data": {
        "keywords": ["revenue", "sales", "income", "turnover", "receipts"],
        "severity": "high",
        "description": "Revenue and income related data"
    },
    "profit_data": {
        "keywords": ["profit", "pat", "pbt", "ebitda", "margin", "surplus"],
        "severity": "high",
        "description": "Profitability metrics"
    },
    "asset_data": {
        "keywords": ["assets", "property", "equipment", "inventory", "investments"],
        "severity": "medium",
        "description": "Asset related information"
    },
    "liability_data": {
        "keywords": ["liability", "debt", "loan", "borrowing", "payable"],
        "severity": "high",
        "description": "Liability and debt information"
    },
    "shareholding_data": {
        "keywords": ["share", "equity", "holding", "stake", "promoter", "investor"],
        "severity": "high",
        "description": "Shareholding pattern data"
    },
    "governance_data": {
        "keywords": ["director", "board", "committee", "chairman", "ceo", "md"],
        "severity": "medium",
        "description": "Corporate governance data"
    }
}

# Required Fields for SEBI Compliance Check
SEBI_REQUIRED_FIELDS = {
    "company_info": ["company_name", "cin_number", "company_type"],
    "financial": ["total_revenue", "net_profit", "total_assets", "total_liabilities", "net_worth"],
    "capital": ["issued_capital", "promoter_shares", "public_shares"],
    "governance": ["board_size", "independent_directors", "women_directors"],
    "audit": ["statutory_audit_completed", "secretarial_audit_completed"]
}

def get_all_sebi_rules():
    """Get all SEBI rules as a combined dictionary"""
    all_rules = {}
    all_rules.update(SEBI_ICDR_RULES)
    all_rules.update(SEBI_LODR_RULES)
    return all_rules

def get_sebi_rule_by_id(rule_id):
    """Get a specific SEBI rule by its ID"""
    all_rules = get_all_sebi_rules()
    for category, rules in all_rules.items():
        for rule_name, rule_data in rules.items():
            if rule_data.get('rule_id') == rule_id:
                return rule_data
    return None

def get_sebi_rules_by_severity(severity):
    """Get all SEBI rules of a specific severity"""
    matching_rules = []
    all_rules = get_all_sebi_rules()
    for category, rules in all_rules.items():
        for rule_name, rule_data in rules.items():
            if rule_data.get('severity') == severity:
                matching_rules.append({
                    'category': category,
                    'rule_name': rule_name,
                    'rule_data': rule_data
                })
    return matching_rules

def get_sebi_required_fields():
    """Get all required fields for SEBI compliance check"""
    all_fields = []
    for category, fields in SEBI_REQUIRED_FIELDS.items():
        all_fields.extend(fields)
    return list(set(all_fields))

def calculate_sebi_score(compliance_results):
    """Calculate overall SEBI compliance score"""
    total_score = 0
    for category, weight in SEBI_COMPLIANCE_WEIGHTS.items():
        if category in compliance_results:
            category_score = compliance_results[category].get('score', 0)
            total_score += (category_score * weight / 100)
    return round(total_score, 2)

def get_sebi_penalty_description(penalty_id):
    """Get penalty description by ID"""
    for penalty_name, penalty_data in SEBI_PENALTIES.items():
        if penalty_data.get('penalty_id') == penalty_id:
            return penalty_data
    return None