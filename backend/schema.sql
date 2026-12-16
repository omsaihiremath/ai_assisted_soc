-- AI-SOC database schema, exported from the lab database (structure only, no data).
-- Build a fresh database with: python backend/init_db.py

CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                gid TEXT,
                sid TEXT,
                rev TEXT,
                message TEXT,
                priority INTEGER,
                protocol TEXT,
                source TEXT,
                destination TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
CREATE TABLE IF NOT EXISTS ai_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                model TEXT NOT NULL,
                classification TEXT,
                severity TEXT,
                compromise_confirmed INTEGER,
                explanation TEXT,
                possible_false_positive TEXT,
                recommended_action TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP, mitre_technique_id TEXT, mitre_tactic TEXT, mitre_attack_json TEXT, ai_original_severity TEXT, severity_reason TEXT, severity_source TEXT, observed_outcome TEXT, evidence_assessment TEXT, evidence_supplied INTEGER, correlation_status TEXT, evidence_id INTEGER, correlation_method TEXT, clock_offset_detected INTEGER, ai_original_explanation TEXT,
                FOREIGN KEY (alert_id) REFERENCES alerts(id)
            );
CREATE TABLE IF NOT EXISTS alert_groups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sid TEXT NOT NULL,
                source TEXT NOT NULL,
                destination TEXT NOT NULL,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                occurrence_count INTEGER DEFAULT 1,
                analysis_status TEXT DEFAULT 'pending'
            , protocol TEXT, representative_alert_id INTEGER, analysis_attempts INTEGER DEFAULT 0, last_error TEXT, analyzed_at TEXT, analysis_duration REAL, processing_started_at REAL);
CREATE INDEX IF NOT EXISTS idx_groups_status
            ON alert_groups(analysis_status)
        ;
CREATE TABLE IF NOT EXISTS analyst_reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id INTEGER NOT NULL UNIQUE,
                analyst_name TEXT NOT NULL,
                decision TEXT NOT NULL,
                status TEXT NOT NULL,
                notes TEXT,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (report_id) REFERENCES ai_reports(id)
            );
CREATE TABLE IF NOT EXISTS analyst_review_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id INTEGER NOT NULL,
                analyst_name TEXT NOT NULL,
                decision TEXT NOT NULL,
                status TEXT NOT NULL,
                notes TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (report_id) REFERENCES ai_reports(id)
            );
CREATE TABLE IF NOT EXISTS application_evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            event_timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            source_ip TEXT,
            source_port INTEGER,
            authenticated_user TEXT,
            authenticated_role TEXT,
            endpoint TEXT,
            http_status INTEGER,
            admin_setting_modified INTEGER,
            observed_outcome TEXT,
            raw_event_json TEXT NOT NULL,
            received_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
CREATE INDEX IF NOT EXISTS idx_evidence_source_time
        ON application_evidence(source_ip, event_timestamp)
    ;
