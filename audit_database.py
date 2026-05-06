"""
Audit Trail and Compliance History Database Module
Provides persistent storage for audit logs, compliance history, and user actions
"""

import sqlite3
import json
import os
from datetime import datetime
from contextlib import contextmanager
import uuid

DATABASE_PATH = 'compliance_audit.db'

class AuditDatabase:
    """SQLite database manager for audit trail and compliance history"""
    
    def __init__(self, db_path=DATABASE_PATH):
        self.db_path = db_path
        self._init_database()
    
    @contextmanager
    def get_connection(self):
        """Context manager for database connections"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()
    
    def _init_database(self):
        """Initialize database tables"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Audit Log Table - Tracks all user actions and system events
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    event_type VARCHAR(50) NOT NULL,
                    event_category VARCHAR(50) NOT NULL,
                    description TEXT NOT NULL,
                    user_id VARCHAR(100),
                    session_id VARCHAR(100),
                    ip_address VARCHAR(50),
                    user_agent TEXT,
                    resource_type VARCHAR(50),
                    resource_id VARCHAR(100),
                    action VARCHAR(50),
                    status VARCHAR(20) DEFAULT 'success',
                    details TEXT,
                    compliance_type VARCHAR(20),
                    file_name VARCHAR(255),
                    file_size INTEGER,
                    records_processed INTEGER,
                    execution_time_ms INTEGER,
                    error_message TEXT
                )
            ''')
            
            # Compliance History Table - Stores all compliance check results
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS compliance_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    check_id VARCHAR(100) UNIQUE NOT NULL,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    compliance_type VARCHAR(20) NOT NULL,
                    file_name VARCHAR(255),
                    file_hash VARCHAR(64),
                    total_records INTEGER,
                    total_columns INTEGER,
                    overall_score DECIMAL(5,2),
                    risk_level VARCHAR(20),
                    personal_data_fields TEXT,
                    sensitive_data_fields TEXT,
                    category_scores TEXT,
                    rule_violations TEXT,
                    compliance_issues TEXT,
                    recommendations TEXT,
                    penalties TEXT,
                    report_pdf_path VARCHAR(255),
                    report_excel_path VARCHAR(255),
                    user_id VARCHAR(100),
                    session_id VARCHAR(100),
                    notes TEXT,
                    tags TEXT,
                    is_archived BOOLEAN DEFAULT 0
                )
            ''')
            
            # Report Versions Table - Tracks report versions and changes
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS report_versions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    check_id VARCHAR(100) NOT NULL,
                    version INTEGER NOT NULL,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    change_type VARCHAR(50),
                    changed_by VARCHAR(100),
                    previous_score DECIMAL(5,2),
                    new_score DECIMAL(5,2),
                    changes TEXT,
                    notes TEXT,
                    FOREIGN KEY (check_id) REFERENCES compliance_history(check_id)
                )
            ''')
            
            # User Sessions Table - Tracks user sessions
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS user_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id VARCHAR(100) UNIQUE NOT NULL,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    last_activity DATETIME DEFAULT CURRENT_TIMESTAMP,
                    ip_address VARCHAR(50),
                    user_agent TEXT,
                    is_active BOOLEAN DEFAULT 1,
                    total_checks INTEGER DEFAULT 0,
                    total_reports_generated INTEGER DEFAULT 0
                )
            ''')
            
            # Users Table - User authentication and profiles
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id VARCHAR(100) UNIQUE NOT NULL,
                    email VARCHAR(255) UNIQUE NOT NULL,
                    password_hash VARCHAR(255),
                    full_name VARCHAR(255),
                    role VARCHAR(50) DEFAULT 'user',
                    organization VARCHAR(255),
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    last_login DATETIME,
                    is_active BOOLEAN DEFAULT 1,
                    preferences TEXT
                )
            ''')
            
            # Compliance Calendar Table - Important dates and deadlines
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS compliance_calendar (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id VARCHAR(100) UNIQUE NOT NULL,
                    title VARCHAR(255) NOT NULL,
                    description TEXT,
                    event_type VARCHAR(50),
                    compliance_type VARCHAR(20),
                    due_date DATE,
                    reminder_days INTEGER DEFAULT 7,
                    status VARCHAR(20) DEFAULT 'pending',
                    assigned_to VARCHAR(100),
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    completed_at DATETIME,
                    recurrence VARCHAR(50),
                    notes TEXT
                )
            ''')
            
            # Benchmark Data Table - Industry benchmarks for comparison
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS benchmarks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    benchmark_id VARCHAR(100) UNIQUE NOT NULL,
                    industry VARCHAR(100),
                    company_size VARCHAR(50),
                    compliance_type VARCHAR(20),
                    metric_name VARCHAR(100),
                    metric_value DECIMAL(10,2),
                    percentile_25 DECIMAL(10,2),
                    percentile_50 DECIMAL(10,2),
                    percentile_75 DECIMAL(10,2),
                    sample_size INTEGER,
                    period VARCHAR(50),
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    source VARCHAR(255)
                )
            ''')
            
            # System Configuration Table - Stores system settings
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS system_config (
                    key VARCHAR(100) PRIMARY KEY,
                    value TEXT,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    updated_by VARCHAR(100)
                )
            ''')
            
            # Create indexes for better query performance
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_log(event_type)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_compliance_timestamp ON compliance_history(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_compliance_type ON compliance_history(compliance_type)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_compliance_score ON compliance_history(overall_score)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_calendar_due_date ON compliance_calendar(due_date)')
            
            conn.commit()
    
    # ==================== AUDIT LOG METHODS ====================
    
    def log_event(self, event_type, event_category, description, **kwargs):
        """Log an audit event"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO audit_log (
                    event_type, event_category, description,
                    user_id, session_id, ip_address, user_agent,
                    resource_type, resource_id, action, status, details,
                    compliance_type, file_name, file_size, records_processed,
                    execution_time_ms, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                event_type,
                event_category,
                description,
                kwargs.get('user_id'),
                kwargs.get('session_id'),
                kwargs.get('ip_address'),
                kwargs.get('user_agent'),
                kwargs.get('resource_type'),
                kwargs.get('resource_id'),
                kwargs.get('action'),
                kwargs.get('status', 'success'),
                json.dumps(kwargs.get('details')) if kwargs.get('details') else None,
                kwargs.get('compliance_type'),
                kwargs.get('file_name'),
                kwargs.get('file_size'),
                kwargs.get('records_processed'),
                kwargs.get('execution_time_ms'),
                kwargs.get('error_message')
            ))
            conn.commit()
            return cursor.lastrowid
    
    def log_file_upload(self, file_name, file_size, compliance_type, session_id=None, ip_address=None):
        """Log a file upload event"""
        return self.log_event(
            event_type='FILE_UPLOAD',
            event_category='DATA_IMPORT',
            description=f'File uploaded: {file_name}',
            file_name=file_name,
            file_size=file_size,
            compliance_type=compliance_type,
            session_id=session_id,
            ip_address=ip_address,
            resource_type='file',
            action='upload'
        )
    
    def log_compliance_check(self, compliance_type, file_name, records_processed, 
                            score, risk_level, execution_time_ms, session_id=None, ip_address=None, check_id=None):
        """Log a compliance check event"""
        return self.log_event(
            event_type='COMPLIANCE_CHECK',
            event_category='ANALYSIS',
            description=f'Compliance check completed for {file_name}',
            compliance_type=compliance_type,
            file_name=file_name,
            records_processed=records_processed,
            details={'score': score, 'risk_level': risk_level, 'check_id': check_id},
            execution_time_ms=execution_time_ms,
            session_id=session_id,
            ip_address=ip_address,
            resource_type='dataset',
            resource_id=check_id,
            action='analyze'
        )
    
    def log_report_generation(self, report_type, compliance_type, check_id, session_id=None, ip_address=None):
        """Log a report generation event"""
        return self.log_event(
            event_type='REPORT_GENERATION',
            event_category='REPORTING',
            description=f'{report_type.upper()} report generated for {compliance_type} compliance',
            compliance_type=compliance_type,
            resource_type='report',
            resource_id=check_id,
            action=f'generate_{report_type}',
            details={'report_type': report_type, 'check_id': check_id},
            session_id=session_id,
            ip_address=ip_address
        )
    
    def log_error(self, error_type, error_message, details=None, session_id=None, ip_address=None):
        """Log an error event"""
        return self.log_event(
            event_type='ERROR',
            event_category='SYSTEM',
            description=f'Error: {error_type}',
            status='error',
            error_message=error_message,
            details=details,
            session_id=session_id,
            ip_address=ip_address
        )
    
    def log_user_login(self, user_id, session_id, ip_address=None, user_agent=None):
        """Log user login event"""
        return self.log_event(
            event_type='USER_LOGIN',
            event_category='AUTHENTICATION',
            description=f'User logged in: {user_id}',
            user_id=user_id,
            session_id=session_id,
            ip_address=ip_address,
            user_agent=user_agent,
            action='login'
        )
    
    def log_user_logout(self, user_id, session_id, ip_address=None):
        """Log user logout event"""
        return self.log_event(
            event_type='USER_LOGOUT',
            event_category='AUTHENTICATION',
            description=f'User logged out: {user_id}',
            user_id=user_id,
            session_id=session_id,
            ip_address=ip_address,
            action='logout'
        )
    
    def get_audit_logs(self, filters=None, limit=100, offset=0):
        """Retrieve audit logs with optional filtering"""
        query = 'SELECT * FROM audit_log WHERE 1=1'
        params = []
        
        if filters:
            if filters.get('event_type'):
                query += ' AND event_type = ?'
                params.append(filters['event_type'])
            if filters.get('event_category'):
                query += ' AND event_category = ?'
                params.append(filters['event_category'])
            if filters.get('compliance_type'):
                query += ' AND compliance_type = ?'
                params.append(filters['compliance_type'])
            if filters.get('user_id'):
                query += ' AND user_id = ?'
                params.append(filters['user_id'])
            if filters.get('session_id'):
                query += ' AND session_id = ?'
                params.append(filters['session_id'])
            if filters.get('status'):
                query += ' AND status = ?'
                params.append(filters['status'])
            if filters.get('date_from'):
                query += ' AND timestamp >= ?'
                params.append(filters['date_from'])
            if filters.get('date_to'):
                query += ' AND timestamp <= ?'
                params.append(filters['date_to'])
            if filters.get('search'):
                query += ' AND (description LIKE ? OR file_name LIKE ?)'
                search_term = f'%{filters["search"]}%'
                params.extend([search_term, search_term])
        
        query += ' ORDER BY timestamp DESC LIMIT ? OFFSET ?'
        params.extend([limit, offset])
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [dict(row) for row in rows]
    
    def get_audit_log_count(self, filters=None):
        """Get total count of audit logs matching filters"""
        query = 'SELECT COUNT(*) as count FROM audit_log WHERE 1=1'
        params = []
        
        if filters:
            if filters.get('event_type'):
                query += ' AND event_type = ?'
                params.append(filters['event_type'])
            if filters.get('event_category'):
                query += ' AND event_category = ?'
                params.append(filters['event_category'])
            if filters.get('compliance_type'):
                query += ' AND compliance_type = ?'
                params.append(filters['compliance_type'])
            if filters.get('date_from'):
                query += ' AND timestamp >= ?'
                params.append(filters['date_from'])
            if filters.get('date_to'):
                query += ' AND timestamp <= ?'
                params.append(filters['date_to'])
            if filters.get('search'):
                query += ' AND (description LIKE ? OR file_name LIKE ?)'
                search_term = f'%{filters["search"]}%'
                params.extend([search_term, search_term])
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            return cursor.fetchone()['count']
    
    # ==================== COMPLIANCE HISTORY METHODS ====================
    
    def save_compliance_check(self, report_data, compliance_type, file_name=None, 
                             file_hash=None, session_id=None, user_id=None, notes=None, tags=None):
        """Save a compliance check to history"""
        check_id = str(uuid.uuid4())
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO compliance_history (
                    check_id, compliance_type, file_name, file_hash,
                    total_records, total_columns, overall_score, risk_level,
                    personal_data_fields, sensitive_data_fields, category_scores,
                    rule_violations, compliance_issues, recommendations, penalties,
                    user_id, session_id, notes, tags
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                check_id,
                compliance_type,
                file_name,
                file_hash,
                report_data.get('total_records', 0),
                report_data.get('total_columns', 0),
                report_data.get('overall_score', 0),
                report_data.get('risk_level', 'Unknown'),
                json.dumps(report_data.get('personal_data_fields', [])),
                json.dumps(report_data.get('sensitive_data_fields', [])),
                json.dumps(report_data.get('category_scores', {})),
                json.dumps(report_data.get('rule_violations', [])),
                json.dumps(report_data.get('compliance_issues', [])),
                json.dumps(report_data.get('detailed_recommendations', [])),
                json.dumps(report_data.get('penalties_applicable', [])),
                user_id,
                session_id,
                notes,
                json.dumps(tags) if tags else None
            ))
            conn.commit()
            return check_id
    
    def get_compliance_history(self, filters=None, limit=50, offset=0):
        """Retrieve compliance history with optional filtering"""
        query = 'SELECT * FROM compliance_history WHERE is_archived = 0'
        params = []
        
        if filters:
            if filters.get('compliance_type'):
                query += ' AND compliance_type = ?'
                params.append(filters['compliance_type'])
            if filters.get('risk_level'):
                query += ' AND risk_level = ?'
                params.append(filters['risk_level'])
            if filters.get('min_score') is not None:
                query += ' AND overall_score >= ?'
                params.append(filters['min_score'])
            if filters.get('max_score') is not None:
                query += ' AND overall_score <= ?'
                params.append(filters['max_score'])
            if filters.get('date_from'):
                query += ' AND timestamp >= ?'
                params.append(filters['date_from'])
            if filters.get('date_to'):
                query += ' AND timestamp <= ?'
                params.append(filters['date_to'])
            if filters.get('file_name'):
                query += ' AND file_name LIKE ?'
                params.append(f'%{filters["file_name"]}%')
        
        query += ' ORDER BY timestamp DESC LIMIT ? OFFSET ?'
        params.extend([limit, offset])
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
            results = []
            for row in rows:
                result = dict(row)
                # Parse JSON fields
                for field in ['personal_data_fields', 'sensitive_data_fields', 
                             'category_scores', 'rule_violations', 'compliance_issues',
                             'recommendations', 'penalties', 'tags']:
                    if result.get(field):
                        try:
                            result[field] = json.loads(result[field])
                        except:
                            pass
                results.append(result)
            return results
    
    def get_compliance_by_id(self, check_id):
        """Get a specific compliance check by ID"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM compliance_history WHERE check_id = ?', (check_id,))
            row = cursor.fetchone()
            if row:
                result = dict(row)
                for field in ['personal_data_fields', 'sensitive_data_fields', 
                             'category_scores', 'rule_violations', 'compliance_issues',
                             'recommendations', 'penalties', 'tags']:
                    if result.get(field):
                        try:
                            result[field] = json.loads(result[field])
                        except:
                            pass
                return result
            return None
    
    def delete_compliance_check(self, check_id):
        """Delete a compliance check record"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('DELETE FROM compliance_history WHERE check_id = ?', (check_id,))
            conn.commit()
            return cursor.rowcount > 0
    
    def get_compliance_statistics(self, days=30, user_id=None):
        """Get compliance statistics for dashboard, optionally filtered by user"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Base WHERE clause with optional user filter
            user_filter = 'AND user_id = ?' if user_id else ''
            user_params = (user_id,) if user_id else ()
            
            # Total checks in period
            cursor.execute(f'''
                SELECT COUNT(*) as count FROM compliance_history 
                WHERE timestamp >= datetime('now', ?) {user_filter}
            ''', (f'-{days} days',) + user_params)
            total_checks = cursor.fetchone()['count']
            
            # Average score
            cursor.execute(f'''
                SELECT AVG(overall_score) as avg_score FROM compliance_history 
                WHERE timestamp >= datetime('now', ?) {user_filter}
            ''', (f'-{days} days',) + user_params)
            avg_score = cursor.fetchone()['avg_score'] or 0
            
            # Checks by compliance type
            cursor.execute(f'''
                SELECT compliance_type, COUNT(*) as count 
                FROM compliance_history 
                WHERE timestamp >= datetime('now', ?) {user_filter}
                GROUP BY compliance_type
            ''', (f'-{days} days',) + user_params)
            by_type = {row['compliance_type']: row['count'] for row in cursor.fetchall()}
            
            # Checks by risk level
            cursor.execute(f'''
                SELECT risk_level, COUNT(*) as count 
                FROM compliance_history 
                WHERE timestamp >= datetime('now', ?) {user_filter}
                GROUP BY risk_level
            ''', (f'-{days} days',) + user_params)
            by_risk = {row['risk_level']: row['count'] for row in cursor.fetchall()}
            
            # Score trend (daily averages)
            cursor.execute(f'''
                SELECT DATE(timestamp) as date, AVG(overall_score) as avg_score
                FROM compliance_history 
                WHERE timestamp >= datetime('now', ?) {user_filter}
                GROUP BY DATE(timestamp)
                ORDER BY date
            ''', (f'-{days} days',) + user_params)
            score_trend = [{'date': row['date'], 'score': row['avg_score']} for row in cursor.fetchall()]
            
            return {
                'total_checks': total_checks,
                'average_score': round(avg_score, 2),
                'by_compliance_type': by_type,
                'by_risk_level': by_risk,
                'score_trend': score_trend,
                'period_days': days
            }
    
    # ==================== SESSION METHODS ====================
    
    def create_session(self, ip_address=None, user_agent=None):
        """Create a new session"""
        session_id = str(uuid.uuid4())
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO user_sessions (session_id, ip_address, user_agent)
                VALUES (?, ?, ?)
            ''', (session_id, ip_address, user_agent))
            conn.commit()
            return session_id
    
    def update_session_activity(self, session_id, increment_checks=True, increment_reports=False):
        """Update session last activity"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if increment_checks and increment_reports:
                cursor.execute('''
                    UPDATE user_sessions 
                    SET last_activity = CURRENT_TIMESTAMP,
                        total_checks = total_checks + 1,
                        total_reports_generated = total_reports_generated + 1
                    WHERE session_id = ?
                ''', (session_id,))
            elif increment_checks:
                cursor.execute('''
                    UPDATE user_sessions 
                    SET last_activity = CURRENT_TIMESTAMP,
                        total_checks = total_checks + 1
                    WHERE session_id = ?
                ''', (session_id,))
            elif increment_reports:
                cursor.execute('''
                    UPDATE user_sessions 
                    SET last_activity = CURRENT_TIMESTAMP,
                        total_reports_generated = total_reports_generated + 1
                    WHERE session_id = ?
                ''', (session_id,))
            else:
                cursor.execute('''
                    UPDATE user_sessions 
                    SET last_activity = CURRENT_TIMESTAMP
                    WHERE session_id = ?
                ''', (session_id,))
            conn.commit()
    
    def get_session(self, session_id):
        """Get session details"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM user_sessions WHERE session_id = ?', (session_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    # ==================== USER METHODS ====================
    
    def create_user(self, email, password_hash, full_name=None, organization=None, role='user'):
        """Create a new user"""
        user_id = str(uuid.uuid4())
        with self.get_connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute('''
                    INSERT INTO users (user_id, email, password_hash, full_name, organization, role)
                    VALUES (?, ?, ?, ?, ?, ?)
                ''', (user_id, email, password_hash, full_name, organization, role))
                conn.commit()
                return user_id
            except sqlite3.IntegrityError:
                return None  # Email already exists
    
    def get_user_by_email(self, email):
        """Get user by email"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM users WHERE email = ?', (email,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    def get_user_by_id(self, user_id):
        """Get user by ID"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM users WHERE user_id = ?', (user_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    def update_user_last_login(self, user_id):
        """Update user's last login timestamp"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE user_id = ?', (user_id,))
            conn.commit()
    
    # ==================== CALENDAR METHODS ====================
    
    def add_calendar_event(self, title, description, event_type, compliance_type, 
                          due_date, reminder_days=7, assigned_to=None, recurrence=None, notes=None):
        """Add a calendar event"""
        event_id = str(uuid.uuid4())
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO compliance_calendar (
                    event_id, title, description, event_type, compliance_type,
                    due_date, reminder_days, assigned_to, recurrence, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (event_id, title, description, event_type, compliance_type,
                  due_date, reminder_days, assigned_to, recurrence, notes))
            conn.commit()
            return event_id
    
    def get_calendar_events(self, filters=None, limit=50, offset=0):
        """Get calendar events"""
        query = 'SELECT * FROM compliance_calendar WHERE 1=1'
        params = []
        
        if filters:
            if filters.get('status'):
                query += ' AND status = ?'
                params.append(filters['status'])
            if filters.get('compliance_type'):
                query += ' AND compliance_type = ?'
                params.append(filters['compliance_type'])
            if filters.get('date_from'):
                query += ' AND due_date >= ?'
                params.append(filters['date_from'])
            if filters.get('date_to'):
                query += ' AND due_date <= ?'
                params.append(filters['date_to'])
        
        query += ' ORDER BY due_date LIMIT ? OFFSET ?'
        params.extend([limit, offset])
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
    
    def get_upcoming_events(self, days=30):
        """Get upcoming events within specified days"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM compliance_calendar 
                WHERE due_date >= DATE('now') 
                AND due_date <= DATE('now', ?)
                AND status = 'pending'
                ORDER BY due_date
            ''', (f'+{days} days',))
            return [dict(row) for row in cursor.fetchall()]
    
    def complete_calendar_event(self, event_id):
        """Mark a calendar event as completed"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                UPDATE compliance_calendar 
                SET status = 'completed', completed_at = CURRENT_TIMESTAMP
                WHERE event_id = ?
            ''', (event_id,))
            conn.commit()
    
    # ==================== BENCHMARK METHODS ====================
    
    def add_benchmark(self, industry, company_size, compliance_type, metric_name,
                     metric_value, percentile_25, percentile_50, percentile_75,
                     sample_size, period, source=None):
        """Add benchmark data"""
        benchmark_id = str(uuid.uuid4())
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO benchmarks (
                    benchmark_id, industry, company_size, compliance_type,
                    metric_name, metric_value, percentile_25, percentile_50,
                    percentile_75, sample_size, period, source
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (benchmark_id, industry, company_size, compliance_type,
                  metric_name, metric_value, percentile_25, percentile_50,
                  percentile_75, sample_size, period, source))
            conn.commit()
            return benchmark_id
    
    def get_benchmarks(self, industry=None, compliance_type=None):
        """Get benchmark data"""
        query = 'SELECT * FROM benchmarks WHERE 1=1'
        params = []
        
        if industry:
            query += ' AND industry = ?'
            params.append(industry)
        if compliance_type:
            query += ' AND compliance_type = ?'
            params.append(compliance_type)
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
    
    def compare_with_benchmark(self, score, industry, compliance_type):
        """Compare a score with industry benchmark"""
        benchmarks = self.get_benchmarks(industry=industry, compliance_type=compliance_type)
        if not benchmarks:
            return None
        
        for benchmark in benchmarks:
            if benchmark['metric_name'] == 'overall_score':
                percentile = 0
                if score >= benchmark['percentile_75']:
                    percentile = 75
                elif score >= benchmark['percentile_50']:
                    percentile = 50
                elif score >= benchmark['percentile_25']:
                    percentile = 25
                
                return {
                    'score': score,
                    'industry_avg': benchmark['metric_value'],
                    'percentile_25': benchmark['percentile_25'],
                    'percentile_50': benchmark['percentile_50'],
                    'percentile_75': benchmark['percentile_75'],
                    'your_percentile': percentile,
                    'sample_size': benchmark['sample_size']
                }
        return None
    
    # ==================== REPORT VERSION METHODS ====================
    
    def add_report_version(self, check_id, change_type, changed_by=None, 
                          previous_score=None, new_score=None, changes=None, notes=None):
        """Add a new version entry for a report"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            # Get next version number
            cursor.execute('SELECT COALESCE(MAX(version), 0) + 1 as next_version FROM report_versions WHERE check_id = ?', (check_id,))
            version = cursor.fetchone()['next_version']
            
            cursor.execute('''
                INSERT INTO report_versions (
                    check_id, version, change_type, changed_by,
                    previous_score, new_score, changes, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (check_id, version, change_type, changed_by, previous_score, new_score, 
                  json.dumps(changes) if changes else None, notes))
            conn.commit()
            return version
    
    def get_report_versions(self, check_id):
        """Get all versions of a report"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM report_versions WHERE check_id = ? ORDER BY version', (check_id,))
            rows = cursor.fetchall()
            results = []
            for row in rows:
                result = dict(row)
                if result.get('changes'):
                    try:
                        result['changes'] = json.loads(result['changes'])
                    except:
                        pass
                results.append(result)
            return results
    
    # ==================== EXPORT METHODS ====================
    
    def export_audit_logs_to_json(self, filters=None):
        """Export audit logs to JSON format"""
        logs = self.get_audit_logs(filters=filters, limit=10000)
        return json.dumps(logs, indent=2, default=str)
    
    def export_compliance_history_to_json(self, filters=None):
        """Export compliance history to JSON format"""
        history = self.get_compliance_history(filters=filters, limit=10000)
        return json.dumps(history, indent=2, default=str)
    
    def get_audit_summary(self, days=7, user_id=None):
        """Get audit summary for dashboard, optionally filtered by user"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Base WHERE clause with optional user filter
            user_filter = 'AND user_id = ?' if user_id else ''
            user_params = (user_id,) if user_id else ()
            
            # Events by type
            cursor.execute(f'''
                SELECT event_type, COUNT(*) as count 
                FROM audit_log 
                WHERE timestamp >= datetime('now', ?) {user_filter}
                GROUP BY event_type
                ORDER BY count DESC
            ''', (f'-{days} days',) + user_params)
            events_by_type = {row['event_type']: row['count'] for row in cursor.fetchall()}
            
            # Events by category
            cursor.execute(f'''
                SELECT event_category, COUNT(*) as count 
                FROM audit_log 
                WHERE timestamp >= datetime('now', ?) {user_filter}
                GROUP BY event_category
                ORDER BY count DESC
            ''', (f'-{days} days',) + user_params)
            events_by_category = {row['event_category']: row['count'] for row in cursor.fetchall()}
            
            # Error count
            cursor.execute(f'''
                SELECT COUNT(*) as count FROM audit_log 
                WHERE status = 'error' AND timestamp >= datetime('now', ?) {user_filter}
            ''', (f'-{days} days',) + user_params)
            error_count = cursor.fetchone()['count']
            
            # Recent activity (last 24 hours)
            cursor.execute(f'''
                SELECT COUNT(*) as count FROM audit_log 
                WHERE timestamp >= datetime('now', '-1 day') {user_filter}
            ''', user_params)
            recent_activity = cursor.fetchone()['count']
            
            return {
                'period_days': days,
                'total_events': sum(events_by_type.values()),
                'events_by_type': events_by_type,
                'events_by_category': events_by_category,
                'error_count': error_count,
                'recent_activity_24h': recent_activity
            }
    
    def get_dashboard_data(self, user_id=None):
        """Get comprehensive dashboard data, optionally filtered by user"""
        return {
            'compliance_stats': self.get_compliance_statistics(days=30, user_id=user_id),
            'audit_summary': self.get_audit_summary(days=7, user_id=user_id),
            'upcoming_events': self.get_upcoming_events(days=30)
        }
    
    def clear_user_data(self, user_id):
        """Clear all data for a specific user (compliance history, audit logs, sessions)"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # Delete user's compliance history
            cursor.execute(
                'DELETE FROM compliance_history WHERE user_id = ?',
                (user_id,)
            )
            
            # Delete user's audit logs
            cursor.execute(
                'DELETE FROM audit_log WHERE user_id = ?',
                (user_id,)
            )
            
            # Delete user's sessions
            cursor.execute(
                'DELETE FROM user_sessions WHERE user_id = ?',
                (user_id,)
            )
            
            # Delete user's calendar events
            cursor.execute(
                'DELETE FROM compliance_calendar WHERE user_id = ?',
                (user_id,)
            )
            
            # Delete user's benchmarks
            cursor.execute(
                'DELETE FROM benchmarks WHERE user_id = ?',
                (user_id,)
            )
            
            conn.commit()
            
            return {
                'success': True,
                'message': f'All data cleared for user {user_id}'
            }


# Create global instance
audit_db = AuditDatabase()