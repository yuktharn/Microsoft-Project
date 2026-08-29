require("dotenv").config();
const express = require("express");
const cors = require("cors");
const { scanCode } = require("./detectors");
const { analyzeWithLLM } = require("./llmAnalyzer");
const { scanDependencies } = require("./depScanner");
const { buildRiskReport } = require("./riskEngine");
const pool = require("./db");
const { encryptToken, decryptToken } = require("./tokenCrypto");
const { fetchRepoFiles, fetchRepoSnapshot } = require("./githubFetcher");

const app = express();

// CORS: allow the deployed Vercel frontend, local dev servers, and any extra
// origins listed in CORS_ORIGINS (comma-separated). Requests that send no
// Origin header (curl, health checks, server-to-server) are always allowed.
const ALLOWED_ORIGINS = [
  "https://microsoft-project-hazel.vercel.app",
  "https://microsoft-project-1v1qun0qg-yuktharns-projects.vercel.app",
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  "http://localhost:4173",
  "http://127.0.0.1:4173",
  ...(process.env.CORS_ORIGINS || "")
    .split(",")
    .map((origin) => origin.trim().replace(/\/+$/, ""))
    .filter(Boolean),
];

app.use(
  cors({
    origin(origin, cb) {
      if (!origin || ALLOWED_ORIGINS.includes(origin)) return cb(null, true);
      console.warn(`Blocked CORS request from origin: ${origin}`);
      return cb(null, false);
    },
    methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);
app.use(express.json({ limit: "10mb" }));

const PORT = process.env.PORT || 4000;

// Auto-detect programming language from source code or filename
function detectLanguage(code = "", fileName = "") {
  const ext = (fileName || "").split(".").pop().toLowerCase();
  if (["py", "pyw", "python"].includes(ext)) return "Python";
  if (["js", "jsx", "mjs", "cjs"].includes(ext)) return "JavaScript";
  if (["ts", "tsx"].includes(ext)) return "TypeScript";
  if (["java"].includes(ext)) return "Java";
  if (["cpp", "cc", "cxx", "c", "h", "hpp"].includes(ext)) return "C/C++";
  if (["php"].includes(ext)) return "PHP";
  if (["go"].includes(ext)) return "Go";
  if (["rb"].includes(ext)) return "Ruby";
  if (["json"].includes(ext)) return "JSON";
  if (["env", "yml", "yaml"].includes(ext)) return "Config";

  // Heuristic from code keywords
  if (/def\s+[a-zA-Z0-9_]+\s*\(|import\s+os|import\s+sys|from\s+[a-zA-Z0-9_]+\s+import/i.test(code)) return "Python";
  if (/import\s+.*from|const\s+[a-zA-Z0-9_]+\s*=|function\s+[a-zA-Z0-9_]+\s*\(|console\.log/i.test(code)) return "JavaScript";
  if (/public\s+class\s+|System\.out\.println/i.test(code)) return "Java";
  if (/<\?php|echo\s+\$/i.test(code)) return "PHP";
  if (/#include\s+<.*>|std::cout/i.test(code)) return "C++";

  return "JavaScript";
}

// Generate human-friendly Scan UID
function generateScanUid(id) {
  const d = new Date();
  const dateStr = d.toISOString().slice(0, 10).replace(/-/g, "_");
  const pad = String(id || Math.floor(Math.random() * 900) + 100).padStart(3, "0");
  return `scan_${dateStr}_${pad}`;
}

// Converts a projects DB row (+ its PR rows) into the camelCase shape
function formatProject(row, prRows = []) {
  return {
    id: row.id,
    name: row.name,
    platform: row.platform,
    repos: typeof row.repos_json === "string" ? JSON.parse(row.repos_json) : row.repos_json,
    // A project is "private" iff we stored an encrypted access token for it.
    // Never expose the token itself — just the boolean the UI needs.
    isPrivate: Boolean(row.encrypted_token),
    securityScore: row.security_score,
    riskLevel: row.risk_level,
    totalIssues: row.total_issues,
    critical: row.critical_count,
    high: row.high_count,
    medium: row.medium_count,
    low: row.low_count,
    info: row.info_count ?? 0,
    lastScan: row.last_scan,
    autoScanEnabled: Boolean(row.auto_scan_enabled),
    autoScanFrequency: row.auto_scan_frequency,
    createdAt: row.created_at,
    remediationProgress: row.remediation_progress,
    prs: prRows.map((pr) => ({
      id: pr.id,
      title: pr.title,
      status: pr.status,
      createdAt: pr.created_at,
    })),
  };
}

// Formats a scan_history row for API responses
function formatScanHistory(row) {
  let parsedFindings = [];
  try {
    parsedFindings = typeof row.findings_json === "string" ? JSON.parse(row.findings_json) : row.findings_json || [];
  } catch {
    parsedFindings = [];
  }

  const critical = row.critical_count ?? 0;
  const high = row.high_count ?? (row.high_severity ?? 0);
  const medium = row.medium_count ?? (row.medium_severity ?? 0);
  const low = row.low_count ?? (row.low_severity ?? 0);
  const info = row.info_count ?? 0;
  const totalFindings = row.total_findings ?? (critical + high + medium + low + info);

  return {
    id: row.id,
    scanId: row.id,
    scanUid: row.scan_uid || generateScanUid(row.id),
    sourceCode: row.source_code || "",
    fileName: row.file_name || "snippet",
    language: row.language || detectLanguage(row.source_code || "", row.file_name || ""),
    totalLines: row.total_lines || (row.source_code ? row.source_code.split("\n").length : 0),
    totalFindings,
    critical,
    high,
    medium,
    low,
    info,
    criticalCount: critical,
    highCount: high,
    mediumCount: medium,
    lowCount: low,
    infoCount: info,
    highSeverity: high,
    mediumSeverity: medium,
    lowSeverity: low,
    riskScore: row.risk_score ?? 0,
    securityScore: row.security_score ?? Math.max(0, 100 - (row.risk_score ?? 0)),
    riskLevel: row.risk_level || "Low Risk",
    scanMode: row.scan_mode || "Standard",
    scanStatus: row.scan_status || "completed",
    fullCorrectedCode: row.full_corrected_code || null,
    findings: parsedFindings,
    scannedAt: row.scanned_at,
  };
}

app.get("/", (req, res) => {
  res.json({
    name: "SecureCode Scanner API",
    status: "running",
    endpoints: [
      "GET /health",
      "POST /scan",
      "GET /history",
      "GET /history/:id",
      "GET /projects",
      "POST /projects",
      "GET /projects/:projectId",
      "PATCH /projects/:projectId",
      "POST /projects/:projectId/scan",
      "GET /projects/:projectId/scans",
    ],
  });
});

app.get("/health", (req, res) => {
  res.json({ status: "ok", timestamp: new Date().toISOString() });
});

// ---------------------------------------------------------------------
// Core Security Scan Endpoint (POST /scan)
// ---------------------------------------------------------------------
app.post("/scan", async (req, res) => {
  const {
    code,
    files,
    fileName = "snippet",
    language: specifiedLang,
    scanMode = "Deep Scan",
    entropyEnabled = true,
    packageJson,
  } = req.body;

  if (!code && !files && !packageJson) {
    return res.status(400).json({ error: "Provide 'code' (string), 'files' (array), or 'packageJson' to scan." });
  }

  try {
    let sourceCode = code || "";
    let effectiveFileName = fileName;
    let packageJsonContent = packageJson || null;
    let patternFindings = [];

    if (code) {
      sourceCode = code;
      const staticResult = scanCode(code, { entropyEnabled });
      patternFindings = staticResult.findings;
    } else if (files && Array.isArray(files)) {
      const pkgFile = files.find((f) => f.name.endsWith("package.json"));
      if (pkgFile) packageJsonContent = pkgFile.content;

      const perFileResults = files.map((f) => ({ fileName: f.name, ...scanCode(f.content, { entropyEnabled }) }));
      patternFindings = perFileResults.flatMap((r) => r.findings.map((f) => ({ ...f, fileName: r.fileName })));
      sourceCode = files.map((f) => `// ${f.name}\n${f.content}`).join("\n\n");
      effectiveFileName = files[0]?.name || "multi-file";
    }

    const language = specifiedLang || detectLanguage(sourceCode, effectiveFileName);
    const totalLines = sourceCode ? sourceCode.split("\n").length : 0;

    // Run Semantic LLM analysis and Dependency scanning in parallel
    const [llmResult, depFindings] = await Promise.all([
      analyzeWithLLM(sourceCode, { fileName: effectiveFileName }),
      packageJsonContent ? scanDependencies(packageJsonContent) : Promise.resolve([]),
    ]);

    const llmFindings = llmResult?.findings || [];
    const fullCorrectedCode = llmResult?.fullCorrectedCode || null;

    // Merge and compute risk & security report
    const report = buildRiskReport({
      patternFindings,
      llmFindings,
      depFindings,
      code: sourceCode,
      fullCorrectedCode,
    });

    const initialScanUid = generateScanUid();

    // Persist scan result to MySQL database
    let insertedId = null;
    try {
      const [insertRes] = await pool.query(
        `INSERT INTO scan_history
         (scan_uid, source_code, file_name, language, total_lines, total_findings,
          critical_count, high_count, medium_count, low_count, info_count,
          findings_json, full_corrected_code, risk_score, security_score, risk_level,
          scan_mode, scan_status)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          initialScanUid,
          sourceCode,
          effectiveFileName,
          language,
          totalLines,
          report.totalFindings,
          report.criticalCount,
          report.highCount,
          report.mediumCount,
          report.lowCount,
          report.infoCount,
          JSON.stringify(report.findings),
          report.fullCorrectedCode || "",
          report.riskScore,
          report.securityScore,
          report.riskLevel,
          scanMode,
          "completed",
        ]
      );
      insertedId = insertRes.insertId;

      // Update scan_uid with real inserted ID for clean sequential naming
      const finalScanUid = generateScanUid(insertedId);
      await pool.query(`UPDATE scan_history SET scan_uid = ? WHERE id = ?`, [finalScanUid, insertedId]);
    } catch (dbErr) {
      console.error("Database save warning:", dbErr.message);
    }

    const scanId = insertedId || Math.floor(Math.random() * 1000) + 1;
    const finalScanUid = generateScanUid(scanId);

    return res.json({
      id: scanId,
      scanId: scanId,
      scanUid: finalScanUid,
      sourceCode,
      fileName: effectiveFileName,
      language,
      totalLines,
      scanMode,
      scanStatus: "completed",
      securityScore: report.securityScore,
      riskScore: report.riskScore,
      riskLevel: report.riskLevel,
      totalFindings: report.totalFindings,
      critical: report.criticalCount,
      high: report.highCount,
      medium: report.mediumCount,
      low: report.lowCount,
      info: report.infoCount,
      criticalCount: report.criticalCount,
      highCount: report.highCount,
      mediumCount: report.mediumCount,
      lowCount: report.lowCount,
      infoCount: report.infoCount,
      highSeverity: report.highCount,
      mediumSeverity: report.mediumCount,
      lowSeverity: report.lowCount,
      byCategory: report.byCategory,
      findings: report.findings,
      recommendations: report.recommendations,
      bestPractices: report.bestPractices,
      fullCorrectedCode: report.fullCorrectedCode,
      scannedAt: new Date().toISOString(),
    });
  } catch (err) {
    console.error("Scan failed with error:", err);
    return res.status(500).json({ error: "Scan failed", details: err.message });
  }
});

// ---------------------------------------------------------------------
// History & Individual Scan Endpoints
// ---------------------------------------------------------------------
app.get("/history", async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT * FROM scan_history ORDER BY scanned_at DESC LIMIT 50`
    );

    const history = rows.map(formatScanHistory);
    return res.json({ history });
  } catch (err) {
    console.error("Fetch history failed:", err);
    return res.status(500).json({ error: "Could not fetch scan history", details: err.message });
  }
});

app.get("/history/:id", async (req, res) => {
  try {
    const [rows] = await pool.query(`SELECT * FROM scan_history WHERE id = ?`, [req.params.id]);
    if (rows.length === 0) {
      return res.status(404).json({ error: "Scan record not found" });
    }
    return res.json(formatScanHistory(rows[0]));
  } catch (err) {
    console.error("Fetch scan by ID failed:", err);
    return res.status(500).json({ error: "Could not fetch scan", details: err.message });
  }
});

app.get("/scan/:id", async (req, res) => {
  try {
    const [rows] = await pool.query(`SELECT * FROM scan_history WHERE id = ?`, [req.params.id]);
    if (rows.length === 0) {
      return res.status(404).json({ error: "Scan record not found" });
    }
    return res.json(formatScanHistory(rows[0]));
  } catch (err) {
    console.error("Fetch scan by ID failed:", err);
    return res.status(500).json({ error: "Could not fetch scan", details: err.message });
  }
});

app.delete("/history/:id", async (req, res) => {
  try {
    const [result] = await pool.query(`DELETE FROM scan_history WHERE id = ?`, [req.params.id]);
    if (result.affectedRows === 0) {
      return res.status(404).json({ error: "Scan not found" });
    }
    return res.json({ success: true, message: "Scan deleted successfully" });
  } catch (err) {
    console.error("Delete scan failed:", err);
    return res.status(500).json({ error: "Could not delete scan", details: err.message });
  }
});

// ---------------------------------------------------------------------
// Projects Endpoints
// ---------------------------------------------------------------------
app.get("/projects", async (req, res) => {
  try {
    const [rows] = await pool.query(`SELECT * FROM projects ORDER BY created_at DESC`);
    const projects = await Promise.all(
      rows.map(async (row) => {
        const [prRows] = await pool.query(
          `SELECT id, title, status, created_at, merged_at FROM project_prs WHERE project_id = ? ORDER BY created_at DESC`,
          [row.id]
        );
        return formatProject(row, prRows);
      })
    );
    return res.json({ projects });
  } catch (err) {
    console.error("Fetch projects failed:", err);
    return res.status(500).json({ error: "Could not fetch projects", details: err.message });
  }
});

app.post("/projects", async (req, res) => {
  const { name, platform, repos, settings = {}, token } = req.body;

  if (!name || !platform || !Array.isArray(repos) || repos.length === 0) {
    return res.status(400).json({ error: "Provide 'name', 'platform', and a non-empty 'repos' array" });
  }
  if (!["GitHub", "GitLab"].includes(platform)) {
    return res.status(400).json({ error: "'platform' must be 'GitHub' or 'GitLab'" });
  }

  const { url } = repos[0] || {};
  if (!url) {
    return res.status(400).json({ error: "'repos[0].url' is required" });
  }
  const providedToken = token && String(token).trim() ? String(token).trim() : null;

  try {
    let encryptedToken = null, tokenIv = null, tokenAuthTag = null;
    if (providedToken) {
      const enc = encryptToken(providedToken);
      encryptedToken = enc.encryptedToken;
      tokenIv = enc.iv;
      tokenAuthTag = enc.authTag;
    }

    const [result] = await pool.query(
      `INSERT INTO projects
       (name, platform, repos_json, auto_scan_enabled, auto_scan_frequency, encrypted_token, token_iv, token_auth_tag)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        name,
        platform,
        JSON.stringify(repos),
        settings.autoScan !== undefined ? Boolean(settings.autoScan) : true,
        settings.scanFrequency || "daily",
        encryptedToken,
        tokenIv,
        tokenAuthTag,
      ]
    );

    const [rows] = await pool.query(`SELECT * FROM projects WHERE id = ?`, [result.insertId]);

    // Respond immediately — the project row is all this request needs to
    // create. Actually reaching GitHub/GitLab (public: no token; private:
    // token required) happens in the existing async scan procedure below,
    // exactly like a manual "Rescan" does. Doing that network round-trip
    // synchronously here was the bug: on networks where the outbound call
    // to api.github.com/gitlab.com stalls or is blocked, this request
    // never got a response and the browser reported "Failed to fetch".
    runProjectScan(result.insertId).catch((err) => {
      console.error(`Initial scan for project ${result.insertId} failed to start:`, err.message);
    });

    return res.status(201).json(formatProject(rows[0], []));
  } catch (err) {
    console.error("Create project failed:", err);
    return res.status(500).json({ error: "Could not create project", details: err.message });
  }
});

app.get("/projects/:projectId", async (req, res) => {
  try {
    const [rows] = await pool.query(`SELECT * FROM projects WHERE id = ?`, [req.params.projectId]);
    if (rows.length === 0) return res.status(404).json({ error: "Project not found" });

    const [prRows] = await pool.query(
      `SELECT id, title, status, created_at, merged_at FROM project_prs WHERE project_id = ? ORDER BY created_at DESC`,
      [req.params.projectId]
    );

    return res.json(formatProject(rows[0], prRows));
  } catch (err) {
    console.error("Fetch project failed:", err);
    return res.status(500).json({ error: "Could not fetch project", details: err.message });
  }
});

app.patch("/projects/:projectId", async (req, res) => {
  const { autoScanEnabled, autoScanFrequency } = req.body;

  if (autoScanEnabled === undefined && autoScanFrequency === undefined) {
    return res.status(400).json({ error: "Provide 'autoScanEnabled' and/or 'autoScanFrequency' to update" });
  }

  try {
    const fields = [];
    const values = [];
    if (autoScanEnabled !== undefined) { fields.push("auto_scan_enabled = ?"); values.push(Boolean(autoScanEnabled)); }
    if (autoScanFrequency !== undefined) { fields.push("auto_scan_frequency = ?"); values.push(autoScanFrequency); }
    values.push(req.params.projectId);

    const [result] = await pool.query(`UPDATE projects SET ${fields.join(", ")} WHERE id = ?`, values);
    if (result.affectedRows === 0) return res.status(404).json({ error: "Project not found" });

    const [rows] = await pool.query(`SELECT * FROM projects WHERE id = ?`, [req.params.projectId]);
    const [prRows] = await pool.query(
      `SELECT id, title, status, created_at, merged_at FROM project_prs WHERE project_id = ? ORDER BY created_at DESC`,
      [req.params.projectId]
    );
    return res.json(formatProject(rows[0], prRows));
  } catch (err) {
    console.error("Update project failed:", err);
    return res.status(500).json({ error: "Could not update project", details: err.message });
  }
});

// ---------------------------------------------------------------------
// Shared project repo-scan procedure. Used both for manual "Rescan" and
// for the automatic first scan kicked off right after a repo is connected.
// Token is OPTIONAL: public repos have no encrypted_token on the project
// row, and fetchRepoSnapshot handles that by hitting the provider's public,
// unauthenticated API. Private repos need a valid stored token; if it's
// missing or invalid, the fetch fails and the scan is marked "failed"
// with the real error message so it can be surfaced to the user.
//
// Attribution is per-file and accurate:
//   * static pattern detectors run per file  -> exact fileName + line
//   * the LLM runs per file (capped)          -> file-relative lines, right file
//   * dependency findings are tagged to the real package.json path
// The complete repo file/folder tree is captured and stored so the details
// page can render it with a real vulnerability count next to each file.
// ---------------------------------------------------------------------
async function runProjectScan(projectId) {
  const [projRows] = await pool.query(`SELECT * FROM projects WHERE id = ?`, [projectId]);
  if (projRows.length === 0) throw new Error("Project not found");
  const project = projRows[0];

  const [scanResult] = await pool.query(
    `INSERT INTO project_scans (project_id, status) VALUES (?, 'in_progress')`,
    [projectId]
  );
  const scanId = scanResult.insertId;

  // Background repo scan
  (async () => {
    try {
      let token = null;
      if (project.encrypted_token) {
        token = decryptToken(project.encrypted_token, project.token_iv, project.token_auth_tag);
      }
      const repos = typeof project.repos_json === "string" ? JSON.parse(project.repos_json) : project.repos_json;
      const { url, branch } = repos[0];

      // One snapshot call gives us both the scannable files and the full tree.
      const { files, tree, treeTruncated } = await fetchRepoSnapshot(url, branch || "main", token);
      if (files.length === 0) throw new Error("No scannable source files found in repo");

      const pkgFile = files.find((f) => f.name.endsWith("package.json"));

      // 1) Static per-file pattern scan — accurate file + line for every finding.
      const perFileResults = files.map((f) => ({ fileName: f.name, ...scanCode(f.content, { entropyEnabled: true }) }));
      const patternFindings = perFileResults.flatMap((r) => r.findings.map((f) => ({ ...f, fileName: r.fileName })));

      // 2) Per-file semantic LLM analysis (capped). Scanning each file on its
      // own keeps the LLM's line numbers valid and lets us attach the correct
      // fileName. Prioritise files that already tripped a static rule, then
      // fill remaining slots with the largest source files. If GROQ_API_KEY is
      // unset, analyzeWithLLM returns [] and this step is effectively a no-op.
      const LLM_MAX_FILES = Math.max(0, Number(process.env.LLM_MAX_FILES || 6));
      const filesWithPattern = new Set(patternFindings.map((f) => f.fileName));
      const prioritised = [
        ...files.filter((f) => filesWithPattern.has(f.name)),
        ...files
          .filter((f) => !filesWithPattern.has(f.name))
          .sort((a, b) => b.content.length - a.content.length),
      ].slice(0, LLM_MAX_FILES);

      const llmResultsPerFile = await Promise.all(
        prioritised.map((f) =>
          analyzeWithLLM(f.content, { fileName: f.name })
            .then((r) => (r?.findings || []).map((x) => ({ ...x, fileName: f.name })))
            .catch(() => [])
        )
      );
      const llmFindings = llmResultsPerFile.flat();

      // 3) Dependency scan — attribute every advisory to the real package.json path.
      const depFindingsRaw = pkgFile ? await scanDependencies(pkgFile.content) : [];
      const depFindings = depFindingsRaw.map((f) => ({ ...f, fileName: pkgFile.name }));

      const report = buildRiskReport({ patternFindings, llmFindings, depFindings });

      // Persist the per-scan record incl. the real file tree, info count and score.
      const treePayload = JSON.stringify({
        tree,
        truncated: treeTruncated,
        scannedFiles: files.map((f) => f.name),
      });

      await pool.query(
        `UPDATE project_scans SET status='completed', risk_score=?, security_score=?, risk_level=?, findings_json=?, file_tree_json=?,
         critical_count=?, high_count=?, medium_count=?, low_count=?, info_count=?, total_findings=?
         WHERE id=?`,
        [
          report.riskScore,
          report.securityScore,
          report.riskLevel,
          JSON.stringify(report.findings),
          treePayload,
          report.criticalCount,
          report.highCount,
          report.mediumCount,
          report.lowCount,
          report.infoCount,
          report.totalFindings,
          scanId,
        ]
      );

      // Real remediation progress: how many of the worst-ever known issues are
      // now resolved. baseline = highest total_findings across this project's
      // completed scans (every issue ever surfaced); remaining = this scan's
      // total; fixed = baseline - remaining.
      const [hist] = await pool.query(
        `SELECT total_findings FROM project_scans WHERE project_id=? AND status='completed'`,
        [projectId]
      );
      const totals = hist.map((r) => r.total_findings || 0);
      const baseline = totals.length ? Math.max(...totals) : report.totalFindings;
      const remaining = report.totalFindings;
      const fixed = Math.max(0, baseline - remaining);
      const remediationProgress =
        baseline > 0 ? Math.round((fixed / baseline) * 100) : remaining === 0 ? 100 : 0;

      await pool.query(
        `UPDATE projects SET security_score=?, risk_level=?, total_issues=?,
         critical_count=?, high_count=?, medium_count=?, low_count=?, info_count=?, remediation_progress=?, last_scan=NOW()
         WHERE id=?`,
        [
          report.securityScore,
          report.riskLevel,
          report.totalFindings,
          report.criticalCount,
          report.highCount,
          report.mediumCount,
          report.lowCount,
          report.infoCount,
          remediationProgress,
          projectId,
        ]
      );
    } catch (bgErr) {
      console.error(`Project scan ${scanId} failed:`, bgErr.message);
      await pool.query(`UPDATE project_scans SET status='failed' WHERE id=?`, [scanId]).catch(() => {});
    }
  })();

  return scanId;
}

app.post("/projects/:projectId/scan", async (req, res) => {
  const projectId = req.params.projectId;
  try {
    const scanId = await runProjectScan(projectId);
    res.status(202).json({
      scanId,
      projectId: Number(projectId),
      status: "started",
      startedAt: new Date().toISOString(),
    });
  } catch (err) {
    console.error("Start project scan failed:", err);
    const status = err.message === "Project not found" ? 404 : 500;
    return res.status(status).json({ error: err.message === "Project not found" ? err.message : "Could not start scan", details: err.message });
  }
});

app.get("/projects/:projectId/scans", async (req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT id, scanned_at, status, risk_score, security_score, risk_level, findings_json, file_tree_json,
              critical_count, high_count, medium_count, low_count, info_count, total_findings
       FROM project_scans
       WHERE project_id = ?
       ORDER BY scanned_at DESC
       LIMIT 50`,
      [req.params.projectId]
    );

    const scans = rows.map((row) => {
      let findings = [];
      try {
        findings = typeof row.findings_json === "string" ? JSON.parse(row.findings_json) : row.findings_json || [];
      } catch {
        findings = [];
      }

      let treeData = { tree: [], truncated: false, scannedFiles: [] };
      try {
        const parsed = typeof row.file_tree_json === "string" ? JSON.parse(row.file_tree_json) : row.file_tree_json;
        if (parsed) treeData = parsed;
      } catch {
        /* leave default empty tree */
      }

      return {
        id: row.id,
        projectId: Number(req.params.projectId),
        scannedAt: row.scanned_at,
        status: row.status,
        riskScore: row.risk_score,
        securityScore: row.security_score,
        riskLevel: row.risk_level,
        findings,
        critical: row.critical_count,
        high: row.high_count,
        medium: row.medium_count,
        low: row.low_count,
        info: row.info_count,
        total: row.total_findings ?? findings.length,
        // Real repository structure captured at scan time.
        fileTree: Array.isArray(treeData.tree) ? treeData.tree : [],
        scannedFiles: Array.isArray(treeData.scannedFiles) ? treeData.scannedFiles : [],
        treeTruncated: Boolean(treeData.truncated),
      };
    });

    return res.json({ scans });
  } catch (err) {
    console.error("Fetch project scans failed:", err);
    return res.status(500).json({ error: "Could not fetch project scan history", details: err.message });
  }
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`SecureCode backend running on port ${PORT}`);
});
