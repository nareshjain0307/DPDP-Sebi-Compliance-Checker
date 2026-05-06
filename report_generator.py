"""
Report Generator Module
Generates PDF and Excel reports for DPDP and SEBI compliance checks
"""

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, Image
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from openpyxl import Workbook
from openpyxl.styles import Font, Fill, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter
from openpyxl.chart import PieChart, BarChart, Reference
from datetime import datetime
import io
import os

class ReportGenerator:
    """Generate compliance reports in PDF and Excel formats"""
    
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()
    
    def _setup_custom_styles(self):
        """Setup custom paragraph styles"""
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            alignment=TA_CENTER,
            textColor=colors.HexColor('#1a365d')
        ))
        
        self.styles.add(ParagraphStyle(
            name='CustomHeading',
            parent=self.styles['Heading2'],
            fontSize=16,
            spaceBefore=20,
            spaceAfter=10,
            textColor=colors.HexColor('#2c5282')
        ))
        
        self.styles.add(ParagraphStyle(
            name='CustomBody',
            parent=self.styles['Normal'],
            fontSize=10,
            spaceBefore=6,
            spaceAfter=6,
            alignment=TA_JUSTIFY
        ))
        
        self.styles.add(ParagraphStyle(
            name='ScoreStyle',
            parent=self.styles['Normal'],
            fontSize=36,
            alignment=TA_CENTER,
            textColor=colors.HexColor('#2c5282')
        ))
    
    def generate_pdf_report(self, report_data, compliance_type='dpdp'):
        """Generate a PDF compliance report"""
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=72
        )
        
        story = []
        
        # Ensure report_data is a dict
        if not isinstance(report_data, dict):
            report_data = {}
        
        # Handle 'both' compliance type
        if compliance_type == 'both' and 'dpdp' in report_data and 'sebi' in report_data:
            dpdp_data = report_data['dpdp']
            sebi_data = report_data['sebi']
            title = "DPDP Act 2023 & SEBI Compliance Report"
        else:
            dpdp_data = report_data
            sebi_data = None
            if compliance_type == 'both':
                title = "DPDP Act 2023 & SEBI Compliance Report"
            elif compliance_type == 'dpdp':
                title = "DPDP Act 2023 Compliance Report"
            elif compliance_type == 'sebi':
                title = "SEBI Compliance Report"
            else:
                title = "Compliance Report"
        
        story.append(Paragraph(title, self.styles['CustomTitle']))
        
        # Report metadata
        story.append(Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", self.styles['CustomBody']))
        story.append(Spacer(1, 20))
        
        # Executive Summary
        story.append(Paragraph("Executive Summary", self.styles['CustomHeading']))
        
        # Handle combined scores for 'both' compliance
        if compliance_type == 'both' and sebi_data:
            dpdp_score = dpdp_data.get('overall_score', 0)
            sebi_score = sebi_data.get('overall_score', 0)
            combined_score = round((dpdp_score + sebi_score) / 2)
            risk_level = dpdp_data.get('risk_level', 'Unknown')  # Use DPDP risk level as primary
            
            # Display combined score
            score_color = self._get_score_color(combined_score)
            story.append(Paragraph(f"<font size='36' color='{score_color}'>Combined Score: {combined_score}%</font>", self.styles['ScoreStyle']))
            story.append(Spacer(1, 12))
            story.append(Paragraph(f"DPDP Score: {dpdp_score}% | SEBI Score: {sebi_score}%", self.styles['CustomBody']))
            story.append(Spacer(1, 8))
            story.append(Paragraph(f"Risk Level: <b>{risk_level}</b>", self.styles['CustomBody']))
        else:
            # Single compliance type
            score = dpdp_data.get('overall_score', 0)
            risk_level = dpdp_data.get('risk_level', 'Unknown')
            
            score_color = self._get_score_color(score)
            story.append(Paragraph(f"<font size='48' color='{score_color}'>{score}%</font>", self.styles['ScoreStyle']))
            story.append(Spacer(1, 12))
            story.append(Paragraph(f"Risk Level: <b>{risk_level}</b>", self.styles['CustomBody']))
        
        story.append(Spacer(1, 20))
        
        # Summary table
        summary_data = [
            ['Metric', 'Value'],
            ['Total Records Analyzed', str(dpdp_data.get('total_records', 0))],
            ['Total Columns', str(dpdp_data.get('total_columns', 0))],
        ]
        
        if compliance_type == 'both' and sebi_data:
            summary_data.extend([
                ['Combined Score', f"{combined_score}%"],
                ['DPDP Score', f"{dpdp_score}%"],
                ['SEBI Score', f"{sebi_score}%"],
                ['Risk Level', risk_level],
                ['Personal Data Fields', str(len(dpdp_data.get('personal_data_fields', [])))],
                ['Sensitive Data Fields', str(len(dpdp_data.get('sensitive_data_fields', [])))],
                ['Financial Data Fields', str(len(sebi_data.get('financial_data_fields', [])))],
                ['Governance Data Fields', str(len(sebi_data.get('governance_data_fields', [])))],
            ])
        elif compliance_type == 'dpdp':
            summary_data.extend([
                ['Overall Score', f"{dpdp_data.get('overall_score', 0)}%"],
                ['Risk Level', risk_level],
                ['Personal Data Fields', str(len(dpdp_data.get('personal_data_fields', [])))],
                ['Sensitive Data Fields', str(len(dpdp_data.get('sensitive_data_fields', [])))],
            ])
        else:
            summary_data.extend([
                ['Overall Score', f"{dpdp_data.get('overall_score', 0)}%"],
                ['Risk Level', risk_level],
                ['Financial Data Fields', str(len(dpdp_data.get('financial_data_fields', [])))],
                ['Governance Data Fields', str(len(dpdp_data.get('governance_data_fields', [])))],
            ])
        
        summary_table = Table(summary_data, colWidths=[3*inch, 2*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2c5282')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f7fafc')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e2e8f0')),
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 30))
        
        # Rule Compliance Status
        compliance_status = dpdp_data.get('compliance_status', {})
        if compliance_type == 'both' and sebi_data:
            sebi_compliance_status = sebi_data.get('compliance_status', {})
            compliance_status = {**compliance_status, **sebi_compliance_status}
        
        if compliance_status:
            story.append(Paragraph("Rule Compliance Status", self.styles['CustomHeading']))
            story.append(Paragraph("Detailed breakdown of compliance with specific rules and requirements:", self.styles['CustomBody']))
            story.append(Spacer(1, 10))
            
            # Collect all rules
            compliant_rules = []
            non_compliant_rules = []
            partial_rules = []
            
            for section, rules in compliance_status.items():
                # Handle case where rules might not be a dict
                if not isinstance(rules, dict):
                    continue
                    
                for rule, status in rules.items():
                    rule_info = {
                        'section': str(section).replace('_', ' ').title(),
                        'rule': str(rule).replace('_', ' ').title(),
                        'status': str(status) if status else 'Unknown'
                    }
                    
                    if status == 'Implemented':
                        compliant_rules.append(rule_info)
                    elif status == 'Missing' or status == 'Not Implemented':
                        non_compliant_rules.append(rule_info)
                    else:
                        partial_rules.append(rule_info)
            
            # Compliant Rules Table
            if compliant_rules:
                story.append(Paragraph("✓ Compliant Rules", self.styles['CustomHeading']))
                comp_data = [['Section', 'Rule', 'Status']]
                for rule in compliant_rules[:15]:  # Limit to 15
                    comp_data.append([
                        rule['section'],
                        rule['rule'],
                        'Compliant'
                    ])
                
                comp_table = Table(comp_data, colWidths=[2*inch, 3*inch, 1.5*inch])
                comp_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#38a169')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#c6f6d5')),
                    ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#9ae6b4')),
                ]))
                story.append(comp_table)
                story.append(Spacer(1, 20))
            
            # Non-Compliant Rules Table
            if non_compliant_rules:
                story.append(Paragraph("✗ Non-Compliant Rules", self.styles['CustomHeading']))
                non_comp_data = [['Section', 'Rule', 'Status']]
                for rule in non_compliant_rules[:15]:  # Limit to 15
                    non_comp_data.append([
                        rule['section'],
                        rule['rule'],
                        'Non-Compliant'
                    ])
                
                non_comp_table = Table(non_comp_data, colWidths=[2*inch, 3*inch, 1.5*inch])
                non_comp_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#c53030')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#fed7d7')),
                    ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#feb2b2')),
                ]))
                story.append(non_comp_table)
                story.append(Spacer(1, 20))
            
            # Partial Compliance Rules
            if partial_rules:
                story.append(Paragraph("⚠ Partially Compliant Rules", self.styles['CustomHeading']))
                part_data = [['Section', 'Rule', 'Status']]
                for rule in partial_rules[:10]:  # Limit to 10
                    part_data.append([
                        rule['section'],
                        rule['rule'],
                        'Partial'
                    ])
                
                part_table = Table(part_data, colWidths=[2*inch, 3*inch, 1.5*inch])
                part_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#d69e2e')),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, 0), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
                    ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#fefcbf')),
                    ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#f6e05e')),
                ]))
                story.append(part_table)
                story.append(Spacer(1, 20))
        
        # Category Scores
        category_scores = dpdp_data.get('category_scores', {})
        if compliance_type == 'both' and sebi_data:
            sebi_category_scores = sebi_data.get('category_scores', {})
            # Combine category scores with prefixes
            combined_scores = {}
            for cat, score in category_scores.items():
                combined_scores[f"DPDP - {cat.replace('_', ' ').title()}"] = score
            for cat, score in sebi_category_scores.items():
                combined_scores[f"SEBI - {cat.replace('_', ' ').title()}"] = score
            category_scores = combined_scores
        
        if category_scores:
            story.append(Paragraph("Category-wise Scores", self.styles['CustomHeading']))
            
            cat_data = [['Category', 'Score', 'Status']]
            for category, cat_score in category_scores.items():
                status = self._get_status_label(cat_score)
                cat_data.append([
                    category.replace('_', ' ').title(),
                    f"{cat_score}%",
                    status
                ])
            
            cat_table = Table(cat_data, colWidths=[3*inch, 1.5*inch, 1.5*inch])
            cat_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2c5282')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 10),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
                ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f7fafc')),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#e2e8f0')),
            ]))
            story.append(cat_table)
            story.append(Spacer(1, 30))
        
        # Rule Violations
        violations = dpdp_data.get('rule_violations', [])
        if compliance_type == 'both' and sebi_data:
            sebi_violations = sebi_data.get('rule_violations', [])
            if isinstance(sebi_violations, list):
                violations.extend(sebi_violations)
        
        if violations and isinstance(violations, list):
            story.append(Paragraph("Rule Violations", self.styles['CustomHeading']))
            
            viol_data = [['Rule ID', 'Description', 'Severity']]
            for viol in violations[:20]:  # Limit to 20 violations
                if isinstance(viol, dict):
                    rule_id = str(viol.get('rule', 'N/A'))
                    description = str(viol.get('description', 'N/A'))
                    if len(description) > 50:
                        description = description[:50] + '...'
                    severity = str(viol.get('severity', 'N/A')).upper()
                else:
                    rule_id = str(viol)
                    description = 'N/A'
                    severity = 'N/A'
                    
                viol_data.append([rule_id, description, severity])
            
            viol_table = Table(viol_data, colWidths=[1.5*inch, 3*inch, 1*inch])
            viol_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#c53030')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 10),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
                ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#fff5f5')),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#feb2b2')),
            ]))
            story.append(viol_table)
            story.append(Spacer(1, 30))
        
        # Compliance Issues
        issues = dpdp_data.get('compliance_issues', [])
        if compliance_type == 'both' and sebi_data:
            sebi_issues = sebi_data.get('compliance_issues', [])
            if isinstance(sebi_issues, list):
                issues.extend(sebi_issues)
        
        if issues and isinstance(issues, list):
            story.append(Paragraph("Compliance Issues", self.styles['CustomHeading']))
            for issue in issues[:15]:  # Limit to 15 issues
                story.append(Paragraph(f"• {str(issue)}", self.styles['CustomBody']))
            story.append(Spacer(1, 20))
        
        # Recommendations
        recommendations = dpdp_data.get('detailed_recommendations', [])
        if compliance_type == 'both' and sebi_data:
            sebi_recommendations = sebi_data.get('detailed_recommendations', [])
            if isinstance(sebi_recommendations, list):
                recommendations.extend(sebi_recommendations)
        
        if recommendations and isinstance(recommendations, list):
            story.append(PageBreak())
            story.append(Paragraph("Recommendations", self.styles['CustomHeading']))
            for i, rec in enumerate(recommendations[:20], 1):  # Limit to 20 recommendations
                story.append(Paragraph(f"{i}. {str(rec)}", self.styles['CustomBody']))
        
        # Penalties (if any)
        penalties = dpdp_data.get('penalties_applicable', [])
        if compliance_type == 'both' and sebi_data:
            sebi_penalties = sebi_data.get('penalties_applicable', [])
            if isinstance(sebi_penalties, list):
                penalties.extend(sebi_penalties)
        
        if penalties and isinstance(penalties, list):
            story.append(Spacer(1, 20))
            story.append(Paragraph("Applicable Penalties", self.styles['CustomHeading']))
            
            pen_data = [['Rule', 'Description', 'Max Penalty']]
            for pen in penalties[:10]:
                if isinstance(pen, dict):
                    rule = str(pen.get('rule', 'N/A'))
                    description = str(pen.get('description', 'N/A'))
                    if len(description) > 40:
                        description = description[:40] + '...'
                    max_penalty = str(pen.get('max_penalty', 'N/A'))
                else:
                    rule = str(pen)
                    description = 'N/A'
                    max_penalty = 'N/A'
                    
                pen_data.append([rule, description, max_penalty])
            
            pen_table = Table(pen_data, colWidths=[1.5*inch, 2.5*inch, 2*inch])
            pen_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#dd6b20')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 10),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 10),
                ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#fffaf0')),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#fbd38d')),
            ]))
            story.append(pen_table)
        
        # Footer
        story.append(Spacer(1, 40))
        story.append(Paragraph("─" * 80, self.styles['CustomBody']))
        
        # Footer text based on compliance type
        if compliance_type == 'both':
            footer_text = "This report was generated by the DPDP Act 2023 & SEBI Compliance Checker. This is an automated assessment and should be reviewed by a qualified compliance professional."
        elif compliance_type == 'dpdp':
            footer_text = "This report was generated by the DPDP Act 2023 Compliance Checker. This is an automated assessment and should be reviewed by a qualified compliance professional."
        elif compliance_type == 'sebi':
            footer_text = "This report was generated by the SEBI Compliance Checker. This is an automated assessment and should be reviewed by a qualified compliance professional."
        else:
            footer_text = "This report was generated by the Compliance Checker. This is an automated assessment and should be reviewed by a qualified compliance professional."
        
        story.append(Paragraph(footer_text, self.styles['CustomBody']))
        
        doc.build(story)
        buffer.seek(0)
        return buffer
    
    def generate_excel_report(self, report_data, compliance_type='dpdp'):
        """Generate an Excel compliance report"""
        wb = Workbook()
        
        # Remove default sheet
        default_sheet = wb.active
        default_sheet.title = "Summary"
        
        # Define styles
        header_font = Font(bold=True, color="FFFFFF", size=12)
        header_fill = PatternFill(start_color="2C5282", end_color="2C5282", fill_type="solid")
        title_font = Font(bold=True, size=16, color="1A365D")
        border = Border(
            left=Side(style='thin'),
            right=Side(style='thin'),
            top=Side(style='thin'),
            bottom=Side(style='thin')
        )
        
        # Handle 'both' compliance type
        if compliance_type == 'both' and 'dpdp' in report_data and 'sebi' in report_data:
            dpdp_data = report_data['dpdp']
            sebi_data = report_data['sebi']
            title = "DPDP Act 2023 & SEBI Compliance Report"
        else:
            dpdp_data = report_data
            sebi_data = None
            if compliance_type == 'both':
                title = "DPDP Act 2023 & SEBI Compliance Report"
            elif compliance_type == 'dpdp':
                title = "DPDP Act 2023 Compliance Report"
            elif compliance_type == 'sebi':
                title = "SEBI Compliance Report"
            else:
                title = "Compliance Report"
        
        # Summary Sheet
        ws = default_sheet
        ws['A1'] = title
        ws['A1'].font = title_font
        ws.merge_cells('A1:D1')
        
        ws['A3'] = "Generated on:"
        ws['B3'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        # Summary metrics
        summary_headers = ['Metric', 'Value']
        summary_data = [
            ['Total Records', dpdp_data.get('total_records', 0)],
            ['Total Columns', dpdp_data.get('total_columns', 0)],
        ]
        
        if compliance_type == 'both' and sebi_data:
            dpdp_score = dpdp_data.get('overall_score', 0)
            sebi_score = sebi_data.get('overall_score', 0)
            combined_score = round((dpdp_score + sebi_score) / 2)
            summary_data.extend([
                ['Combined Score', f"{combined_score}%"],
                ['DPDP Score', f"{dpdp_score}%"],
                ['SEBI Score', f"{sebi_score}%"],
                ['Risk Level', dpdp_data.get('risk_level', 'Unknown')],
                ['Personal Data Fields', len(dpdp_data.get('personal_data_fields', []))],
                ['Sensitive Data Fields', len(dpdp_data.get('sensitive_data_fields', []))],
                ['Financial Data Fields', len(sebi_data.get('financial_data_fields', []))],
                ['Governance Data Fields', len(sebi_data.get('governance_data_fields', []))],
            ])
        elif compliance_type == 'dpdp':
            summary_data.extend([
                ['Overall Score', f"{dpdp_data.get('overall_score', 0)}%"],
                ['Risk Level', dpdp_data.get('risk_level', 'Unknown')],
                ['Personal Data Fields', len(dpdp_data.get('personal_data_fields', []))],
                ['Sensitive Data Fields', len(dpdp_data.get('sensitive_data_fields', []))],
            ])
        else:
            summary_data.extend([
                ['Overall Score', f"{dpdp_data.get('overall_score', 0)}%"],
                ['Risk Level', dpdp_data.get('risk_level', 'Unknown')],
                ['Financial Data Fields', len(dpdp_data.get('financial_data_fields', []))],
                ['Governance Data Fields', len(dpdp_data.get('governance_data_fields', []))],
            ])
        
        # Write summary
        row = 5
        for col, header in enumerate(summary_headers, 1):
            cell = ws.cell(row=row, column=col, value=header)
            cell.font = header_font
            cell.fill = header_fill
            cell.border = border
            cell.alignment = Alignment(horizontal='center')
        
        for i, (metric, value) in enumerate(summary_data, 1):
            ws.cell(row=row+i, column=1, value=metric).border = border
            ws.cell(row=row+i, column=2, value=value).border = border
        
        # Category Scores Sheet
        ws2 = wb.create_sheet("Category Scores")
        
        ws2['A1'] = "Category-wise Compliance Scores"
        ws2['A1'].font = title_font
        ws2.merge_cells('A1:C1')
        
        headers = ['Category', 'Score (%)', 'Status']
        row = 3
        for col, header in enumerate(headers, 1):
            cell = ws2.cell(row=row, column=col, value=header)
            cell.font = header_font
            cell.fill = header_fill
            cell.border = border
            cell.alignment = Alignment(horizontal='center')
        
        for i, (category, score) in enumerate(category_scores.items(), 1):
            ws2.cell(row=row+i, column=1, value=category.replace('_', ' ').title()).border = border
            ws2.cell(row=row+i, column=2, value=score).border = border
            status_cell = ws2.cell(row=row+i, column=3, value=self._get_status_label(score))
            status_cell.border = border
            
            # Color code status
            if score >= 80:
                status_cell.fill = PatternFill(start_color="C6F6D5", end_color="C6F6D5", fill_type="solid")
            elif score >= 60:
                status_cell.fill = PatternFill(start_color="FEFCBF", end_color="FEFCBF", fill_type="solid")
            else:
                status_cell.fill = PatternFill(start_color="FED7D7", end_color="FED7D7", fill_type="solid")
        
        # Rule Compliance Status Sheet
        compliance_status = dpdp_data.get('compliance_status', {})
        if compliance_type == 'both' and sebi_data:
            sebi_compliance_status = sebi_data.get('compliance_status', {})
            compliance_status = {**compliance_status, **sebi_compliance_status}
        
        if compliance_status:
            ws_rules = wb.create_sheet("Rule Compliance")
            ws_rules['A1'] = "Detailed Rule Compliance Status"
            ws_rules['A1'].font = title_font
            ws_rules.merge_cells('A1:D1')
            
            headers = ['Section', 'Rule', 'Status', 'Details']
            row = 3
            for col, header in enumerate(headers, 1):
                cell = ws_rules.cell(row=row, column=col, value=header)
                cell.font = header_font
                cell.fill = header_fill
                cell.border = border
                cell.alignment = Alignment(horizontal='center')
            
            row = 4
            for section, rules in compliance_status.items():
                for rule, status in rules.items():
                    ws_rules.cell(row=row, column=1, value=section.replace('_', ' ').title()).border = border
                    ws_rules.cell(row=row, column=2, value=rule.replace('_', ' ').title()).border = border
                    
                    status_cell = ws_rules.cell(row=row, column=3, value=status)
                    status_cell.border = border
                    
                    # Color code status
                    if status == 'Implemented':
                        status_cell.fill = PatternFill(start_color="C6F6D5", end_color="C6F6D5", fill_type="solid")
                        ws_rules.cell(row=row, column=4, value="Rule is properly implemented").border = border
                    elif status in ['Missing', 'Not Implemented']:
                        status_cell.fill = PatternFill(start_color="FED7D7", end_color="FED7D7", fill_type="solid")
                        ws_rules.cell(row=row, column=4, value="Rule requires implementation").border = border
                    else:
                        status_cell.fill = PatternFill(start_color="FEFCBF", end_color="FEFCBF", fill_type="solid")
                        ws_rules.cell(row=row, column=4, value="Rule partially implemented").border = border
                    
                    row += 1
        
        # Violations Sheet
        violations = dpdp_data.get('rule_violations', [])
        if compliance_type == 'both' and sebi_data:
            sebi_violations = sebi_data.get('rule_violations', [])
            violations.extend(sebi_violations)
        
        if violations:
            ws3 = wb.create_sheet("Violations")
            ws3['A1'] = "Rule Violations"
            ws3['A1'].font = title_font
            ws3.merge_cells('A1:D1')
            
            viol_headers = ['Rule ID', 'Description', 'Severity', 'Max Penalty']
            row = 3
            for col, header in enumerate(viol_headers, 1):
                cell = ws3.cell(row=row, column=col, value=header)
                cell.font = header_font
                cell.fill = PatternFill(start_color="C53030", end_color="C53030", fill_type="solid")
                cell.border = border
                cell.alignment = Alignment(horizontal='center')
            
            for i, viol in enumerate(violations, 1):
                ws3.cell(row=row, column=1, value=viol.get('rule', 'N/A')).border = border
                ws3.cell(row=row, column=2, value=viol.get('description', 'N/A')).border = border
                ws3.cell(row=row, column=3, value=viol.get('severity', 'N/A').upper()).border = border
                ws3.cell(row=row, column=4, value=viol.get('max_penalty', 'N/A')).border = border
        
        # Recommendations Sheet
        recommendations = dpdp_data.get('detailed_recommendations', [])
        if compliance_type == 'both' and sebi_data:
            sebi_recommendations = sebi_data.get('detailed_recommendations', [])
            recommendations.extend(sebi_recommendations)
        
        if recommendations:
            ws4 = wb.create_sheet("Recommendations")
            ws4['A1'] = "Compliance Recommendations"
            ws4['A1'].font = title_font
            ws4.merge_cells('A1:B1')
            
            rec_headers = ['#', 'Recommendation']
            row = 3
            for col, header in enumerate(rec_headers, 1):
                cell = ws4.cell(row=row, column=col, value=header)
                cell.font = header_font
                cell.fill = header_fill
                cell.border = border
            
            for i, rec in enumerate(recommendations, 1):
                ws4.cell(row=row+i, column=1, value=i).border = border
                ws4.cell(row=row+i, column=2, value=rec).border = border
        
        # Data Fields Sheet
        if compliance_type == 'dpdp' or (compliance_type == 'both' and dpdp_data):
            personal_fields = dpdp_data.get('personal_data_fields', [])
            sensitive_fields = dpdp_data.get('sensitive_data_fields', [])
            
            if personal_fields or sensitive_fields:
                ws5 = wb.create_sheet("Data Fields")
                ws5['A1'] = "Identified Data Fields"
                ws5['A1'].font = title_font
                ws5.merge_cells('A1:B1')
                
                ws5['A3'] = "Personal Data Fields"
                ws5['A3'].font = Font(bold=True, size=12)
                for i, field in enumerate(personal_fields, 4):
                    ws5.cell(row=i, column=1, value=field)
                
                sens_start = 4 + len(personal_fields) + 2
                ws5.cell(row=sens_start, column=1, value="Sensitive Data Fields").font = Font(bold=True, size=12)
                for i, field in enumerate(sensitive_fields, sens_start + 1):
                    ws5.cell(row=i, column=1, value=field)
        
        # Adjust column widths
        for sheet in wb.worksheets:
            for column in sheet.columns:
                max_length = 0
                column_letter = get_column_letter(column[0].column)
                for cell in column:
                    try:
                        if len(str(cell.value)) > max_length:
                            max_length = len(str(cell.value))
                    except:
                        pass
                adjusted_width = min(max_length + 2, 50)
                sheet.column_dimensions[column_letter].width = adjusted_width
        
        # Save to buffer
        buffer = io.BytesIO()
        wb.save(buffer)
        buffer.seek(0)
        return buffer
    
    def _get_score_color(self, score):
        """Get color based on score"""
        try:
            score = int(score) if isinstance(score, str) else score
        except (ValueError, TypeError):
            score = 0
            
        if score >= 80:
            return '#38a169'  # Green
        elif score >= 60:
            return '#d69e2e'  # Yellow
        elif score >= 40:
            return '#dd6b20'  # Orange
        else:
            return '#c53030'  # Red
    
    def _get_status_label(self, score):
        """Get status label based on score"""
        if score >= 80:
            return 'Compliant'
        elif score >= 60:
            return 'Needs Improvement'
        elif score >= 40:
            return 'Non-Compliant'
        else:
            return 'Critical'


# Create global instance
report_generator = ReportGenerator()
