// db.js
// MySQL connection pool and automatic schema migration.
require("dotenv").config();
const mysql = require("mysql2/promise");

const pool = mysql.createPool({
  host: process.env.DB_HOST || "127.0.0.1",
  port: process.env.DB_PORT || 3306,
  user: process.env.DB_USER || "root",
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME || "securecode",
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
});

// Automatic schema verification and migration
async function ensureSchema() {
  try {
    const conn = await pool.getConnection();
    console.log("Connected to MySQL (SecureCode database)");

    // 1. Ensure scan_history table exists
    await conn.query(`
      CREATE TABLE IF NOT EXISTS scan_history (
        id INT AUTO_INCREMENT PRIMARY KEY,
        scan_uid VARCHAR(100),
        source_code LONGTEXT,
        file_name VARCHAR(255) DEFAULT 'snippet',
        language VARCHAR(50) DEFAULT 'javascript',
        total_lines INT DEFAULT 0,
        total_findings INT DEFAULT 0,
        critical_count INT DEFAULT 0,
        high_count INT DEFAULT 0,
        medium_count INT DEFAULT 0,
        low_count INT DEFAULT 0,
        info_count INT DEFAULT 0,
        findings_json JSON,
        full_corrected_code LONGTEXT,
        risk_score INT DEFAULT 0,
        security_score INT DEFAULT 100,
        risk_level VARCHAR(50) DEFAULT 'Low',
        scan_mode VARCHAR(50) DEFAULT 'Standard',
        scan_status VARCHAR(50) DEFAULT 'completed',
        scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP
      )
    `);

    // Helper to safely add column if missing
    async function addColumnIfMissing(table, colName, colDef) {
      try {
        const [cols] = await conn.query(`SHOW COLUMNS FROM \`${table}\` LIKE ?`, [colName]);
        if (cols.length === 0) {
          await conn.query(`ALTER TABLE \`${table}\` ADD COLUMN \`${colName}\` ${colDef}`);
          console.log(`Added column ${colName} to ${table}`);
        }
      } catch (err) {
        console.warn(`Column check failed for ${colName}:`, err.message);
      }
    }

    await addColumnIfMissing("scan_history", "scan_uid", "VARCHAR(100)");
    await addColumnIfMissing("scan_history", "source_code", "LONGTEXT");
    await addColumnIfMissing("scan_history", "file_name", "VARCHAR(255) DEFAULT 'snippet'");
    await addColumnIfMissing("scan_history", "language", "VARCHAR(50) DEFAULT 'javascript'");
    await addColumnIfMissing("scan_history", "total_lines", "INT DEFAULT 0");
    await addColumnIfMissing("scan_history", "critical_count", "INT DEFAULT 0");
    await addColumnIfMissing("scan_history", "high_count", "INT DEFAULT 0");
    await addColumnIfMissing("scan_history", "medium_count", "INT DEFAULT 0");
    await addColumnIfMissing("scan_history", "low_count", "INT DEFAULT 0");
    await addColumnIfMissing("scan_history", "info_count", "INT DEFAULT 0");
    await addColumnIfMissing("scan_history", "full_corrected_code", "LONGTEXT");
    await addColumnIfMissing("scan_history", "security_score", "INT DEFAULT 100");
    await addColumnIfMissing("scan_history", "scan_mode", "VARCHAR(50) DEFAULT 'Standard'");
    await addColumnIfMissing("scan_history", "scan_status", "VARCHAR(50) DEFAULT 'completed'");

    // 2. Ensure projects table exists
    await conn.query(`
      CREATE TABLE IF NOT EXISTS projects (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        platform ENUM('GitHub', 'GitLab') NOT NULL,
        repos_json JSON NOT NULL,
        security_score INT DEFAULT 0,
        risk_level VARCHAR(50),
        total_issues INT DEFAULT 0,
        critical_count INT DEFAULT 0,
        high_count INT DEFAULT 0,
        medium_count INT DEFAULT 0,
        low_count INT DEFAULT 0,
        info_count INT DEFAULT 0,
        last_scan DATETIME,
        auto_scan_enabled BOOLEAN DEFAULT TRUE,
        auto_scan_frequency ENUM('on-push', 'daily', 'weekly') DEFAULT 'daily',
        encrypted_token TEXT,
        token_iv VARCHAR(255),
        token_auth_tag VARCHAR(255),
        remediation_progress INT DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      )
    `);

    // info_count is new on projects — add it for pre-existing databases.
    await addColumnIfMissing("projects", "info_count", "INT DEFAULT 0");

    // 3. Ensure project_scans table exists
    await conn.query(`
      CREATE TABLE IF NOT EXISTS project_scans (
        id INT AUTO_INCREMENT PRIMARY KEY,
        project_id INT NOT NULL,
        status ENUM('in_progress', 'completed', 'failed') DEFAULT 'in_progress',
        risk_score INT,
        security_score INT DEFAULT 100,
        risk_level VARCHAR(50),
        findings_json JSON,
        file_tree_json JSON,
        critical_count INT DEFAULT 0,
        high_count INT DEFAULT 0,
        medium_count INT DEFAULT 0,
        low_count INT DEFAULT 0,
        info_count INT DEFAULT 0,
        total_findings INT DEFAULT 0,
        scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
      )
    `);

    // New project_scans columns — added for pre-existing databases. These power
    // the repository-details page: the real security score, info-severity count
    // and the full repo file/folder tree captured at scan time.
    await addColumnIfMissing("project_scans", "security_score", "INT DEFAULT 100");
    await addColumnIfMissing("project_scans", "info_count", "INT DEFAULT 0");
    await addColumnIfMissing("project_scans", "file_tree_json", "JSON");

    // 4. Ensure project_prs table exists.
    // index.js reads from this table when formatting projects; creating it here
    // (idempotently) guarantees /projects never 500s on a fresh database.
    await conn.query(`
      CREATE TABLE IF NOT EXISTS project_prs (
        id INT AUTO_INCREMENT PRIMARY KEY,
        project_id INT NOT NULL,
        title VARCHAR(255) NOT NULL,
        status ENUM('draft', 'open', 'merged', 'closed') DEFAULT 'open',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        merged_at DATETIME NULL,
        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
      )
    `);

    conn.release();
  } catch (err) {
    console.error("Could not connect to MySQL / initialize schema:", err.message);
  }
}

ensureSchema();

module.exports = pool;
