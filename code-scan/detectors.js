// detectors.js
// High-precision static security detectors and pattern analyzers.
// Detects real security weaknesses and extracts exact line numbers, vulnerable snippets,
// and concrete secure code corrections based on the submitted code.

// Shannon entropy calculation for secret detection
function shannonEntropy(str) {
  const freq = {};
  for (const char of str) freq[char] = (freq[char] || 0) + 1;
  let entropy = 0;
  const len = str.length;
  for (const char in freq) {
    const p = freq[char] / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function maskSecret(secret) {
  if (!secret) return "";
  if (secret.length <= 8) return "*".repeat(secret.length);
  return secret.slice(0, 4) + "*".repeat(Math.max(secret.length - 8, 4)) + secret.slice(-4);
}

// Extract context lines around a target line number
function extractCodeSnippet(lines, lineNum, context = 1) {
  const start = Math.max(0, lineNum - 1 - context);
  const end = Math.min(lines.length, lineNum + context);
  return lines.slice(start, end).join("\n");
}

// ---------- 1. SECRET & CREDENTIAL DETECTORS ----------
const SECRET_RULES = [
  {
    name: "AWS Access Key ID",
    category: "Secrets Exposure",
    severity: "Critical",
    cwe: "CWE-798: Use of Hard-coded Credentials",
    owasp: "A07:2021-Identification and Authentication Failures",
    regex: /AKIA[0-9A-Z]{16}/g,
    explanation: "An AWS Access Key ID is hardcoded directly in the source code. Anyone with access to the code can identify the cloud account and potentially access cloud resources.",
    impact: "Unauthorized access to AWS infrastructure, data exfiltration, compute resource hijacking, and high cloud billing costs.",
    fix: "Remove the hardcoded key. Store it in an environment variable (e.g. AWS_ACCESS_KEY_ID) or use IAM roles / AWS Secrets Manager.",
    makeCorrection: (line) => line.replace(/["']AKIA[0-9A-Z]{16}["']/g, "process.env.AWS_ACCESS_KEY_ID || os.getenv('AWS_ACCESS_KEY_ID')"),
  },
  {
    name: "Hardcoded API Key",
    category: "Secrets Exposure",
    severity: "Critical",
    cwe: "CWE-798: Use of Hard-coded Credentials",
    owasp: "A07:2021-Identification and Authentication Failures",
    regex: /(?:api[_-]?key|apikey|secret[_-]?key|auth[_-]?token|access[_-]?token|private[_-]?key)\s*[:=]\s*["']([A-Za-z0-9_\-!@#$%^&*+/]{16,})["']/gi,
    explanation: "The API key or authentication token is hardcoded in the source code. This can lead to unauthorized access to external services or internal APIs if the code is exposed publicly or shared.",
    impact: "Attacker can extract the API key and misuse it, leading to data theft, quota exhaustion, unauthorized actions, or financial loss.",
    fix: "Store API keys in environment variables (.env file) or a secure secrets manager (e.g., AWS Secrets Manager, HashiCorp Vault).",
    makeCorrection: (line) => {
      return line.replace(/(["'])[A-Za-z0-9_\-!@#$%^&*+/]{16,}\1/g, "process.env.API_KEY || os.getenv('API_KEY')");
    },
  },
  {
    name: "Stripe Secret / Live API Key",
    category: "Secrets Exposure",
    severity: "Critical",
    cwe: "CWE-798: Use of Hard-coded Credentials",
    owasp: "A07:2021-Identification and Authentication Failures",
    regex: /sk_(?:live|test)_[0-9a-zA-Z]{24,}/g,
    explanation: "A Stripe API key is exposed in plaintext. A live key gives full access to payment processing, customer details, and financial transactions.",
    impact: "Direct financial theft, fraudulent refunds, unauthorized charges, and customer credit card / PII data exposure.",
    fix: "Move Stripe keys into environment variables (STRIPE_SECRET_KEY) and never commit them to version control.",
    makeCorrection: (line) => line.replace(/["']sk_(?:live|test)_[0-9a-zA-Z]{24,}["']/g, "process.env.STRIPE_SECRET_KEY || os.getenv('STRIPE_SECRET_KEY')"),
  },
  {
    name: "Google API Key",
    category: "Secrets Exposure",
    severity: "High",
    cwe: "CWE-798: Use of Hard-coded Credentials",
    owasp: "A07:2021-Identification and Authentication Failures",
    regex: /AIza[0-9A-Za-z\-_]{35}/g,
    explanation: "A Google API key is embedded directly in the source code, allowing unauthorized consumption of Google Cloud APIs and services.",
    impact: "Quota exhaustion, unexpected GCP billing charges, and unauthorized access to configured Google Cloud APIs.",
    fix: "Restrict API key usage in Google Cloud Console by HTTP referrers/IPs, and load it from environment variables.",
    makeCorrection: (line) => line.replace(/["']AIza[0-9A-Za-z\-_]{35}["']/g, "process.env.GOOGLE_API_KEY || os.getenv('GOOGLE_API_KEY')"),
  },
  {
    name: "GitHub Personal Access Token",
    category: "Secrets Exposure",
    severity: "Critical",
    cwe: "CWE-798: Use of Hard-coded Credentials",
    owasp: "A07:2021-Identification and Authentication Failures",
    regex: /gh[pousr]_[A-Za-z0-9]{36,}/g,
    explanation: "A GitHub Personal Access Token or OAuth token is hardcoded in the codebase, granting access to repositories, organizations, and actions.",
    impact: "Source code theft, unauthorized commits, malicious release modifications, and supply chain compromise.",
    fix: "Revoke the token immediately in GitHub settings and load tokens from GitHub Secrets or environment variables.",
    makeCorrection: (line) => line.replace(/["']gh[pousr]_[A-Za-z0-9]{36,}["']/g, "process.env.GITHUB_TOKEN || os.getenv('GITHUB_TOKEN')"),
  },
  {
    name: "Hardcoded Database Password / Connection String",
    category: "Secrets Exposure",
    severity: "Critical",
    cwe: "CWE-798: Use of Hard-coded Credentials",
    owasp: "A07:2021-Identification and Authentication Failures",
    regex: /(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql):\/\/[^:\s]+:([^@\s]+)@[^\s"']+/gi,
    explanation: "A database connection URI with embedded plaintext username and password credentials is hardcoded in the code.",
    impact: "Complete database takeover, unauthorized database modifications, data destruction, and data leaks.",
    fix: "Use environment variables (DATABASE_URL) and separate credentials from database host configuration.",
    makeCorrection: (line) => line.replace(/(["'])(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql):\/\/[^\1]+?\1/g, "process.env.DATABASE_URL || os.getenv('DATABASE_URL')"),
  },
  {
    name: "RSA / Private Key Block",
    category: "Secrets Exposure",
    severity: "Critical",
    cwe: "CWE-312: Cleartext Storage of Sensitive Information",
    owasp: "A02:2021-Cryptographic Failures",
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
    explanation: "An asymmetric private cryptographic key is embedded in plaintext in source code.",
    impact: "Impersonation of the server, TLS decryption, SSH server access, or forging cryptographic signatures.",
    fix: "Load private keys from secure file paths with restricted permissions or a key management vault.",
    makeCorrection: (line) => "// Load private key securely from vault or env path\nconst privateKey = fs.readFileSync(process.env.PRIVATE_KEY_PATH, 'utf8');",
  },
  {
    name: "Generic Bearer / JWT Token",
    category: "Secrets Exposure",
    severity: "High",
    cwe: "CWE-798: Use of Hard-coded Credentials",
    owasp: "A07:2021-Identification and Authentication Failures",
    regex: /Bearer\s+[A-Za-z0-9\-_~+/]{25,}={0,2}/g,
    explanation: "A hardcoded Bearer token is present in the source file, which may allow persistent authorization to services.",
    impact: "Session hijacking and unauthorized API access until token expiration.",
    fix: "Retrieve authorization tokens dynamically via OAuth/Auth flow and store in secure storage.",
    makeCorrection: (line) => line.replace(/Bearer\s+[A-Za-z0-9\-_~+/]{25,}={0,2}/g, "Bearer ${authToken}"),
  },
];

// ---------- 2. CODE VULNERABILITY DETECTORS (SQLi, XSS, Cmd Injection, Auth, etc.) ----------
const CODE_RULES = [
  {
    name: "SQL Injection",
    category: "Injection Flaws",
    severity: "Critical",
    cwe: "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    owasp: "A03:2021-Injection",
    test: (line) => {
      return (
        /(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\s+.*(?:\+|concat|\$\{|\%s|\.format|\.join).*["']/i.test(line) ||
        /(?:query|execute|raw|db\.run|cursor\.execute)\s*\(\s*["'`].*(?:SELECT|INSERT|UPDATE|DELETE).*\$\{/i.test(line) ||
        /(?:query|execute|raw|db\.run|cursor\.execute)\s*\(\s*["'].*(?:SELECT|INSERT|UPDATE|DELETE).*["']\s*\+/i.test(line) ||
        /(?:query|execute)\s*=\s*["'].*(?:SELECT|INSERT|UPDATE|DELETE).*["']\s*\+\s*[a-zA-Z0-9_]+/i.test(line)
      );
    },
    explanation: "User input is directly concatenated or interpolated into a raw SQL query string without parameterization.",
    impact: "Attackers can manipulate query logic to bypass authentication, extract entire databases, modify sensitive records, or execute administrative commands.",
    fix: "Use parameterized queries (prepared statements) with placeholders (? or $1) or an ORM that safely binds variables.",
    makeCorrection: (line) => {
      // Python style
      if (line.includes("cursor.execute") || line.includes("query =") && line.includes("+")) {
        if (line.includes("cursor.execute(query)")) {
          return "cursor.execute(query, (user_id,))";
        }
        return line.replace(/["'].*\+.*(?:\n|$)/, 'query = "SELECT * FROM users WHERE id = %s"  # Use parameterized query').replace(/\s*\+\s*[a-zA-Z0-9_.]+/g, "");
      }
      // Node/JS style
      if (line.includes("db.query") || line.includes("pool.query")) {
        return line.replace(/`SELECT\s+\*\s+FROM\s+([a-zA-Z0-9_]+)\s+WHERE\s+([a-zA-Z0-9_]+)\s*=\s*'\$\{([^}]+)\}'`/i, '"SELECT * FROM $1 WHERE $2 = ?", [$3]')
                   .replace(/["']SELECT\s+\*\s+FROM\s+([a-zA-Z0-9_]+)\s+WHERE\s+([a-zA-Z0-9_]+)\s*=\s*["']\s*\+\s*([a-zA-Z0-9_.]+)/i, '"SELECT * FROM $1 WHERE $2 = ?", [$3]');
      }
      return line.replace(/\+\s*([a-zA-Z0-9_.]+)/, ' /* parameterized: */ "?", [$1]');
    },
  },
  {
    name: "Cross-Site Scripting (XSS)",
    category: "Injection Flaws",
    severity: "High",
    cwe: "CWE-79: Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    owasp: "A03:2021-Injection",
    test: (line) => {
      return (
        /\.innerHTML\s*=\s*(?!["'`][^<]*["'`])[a-zA-Z0-9_.]+/i.test(line) ||
        /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html:\s*(?!sanitize)[a-zA-Z0-9_.]+/i.test(line) ||
        /document\.write\s*\(\s*(?!["'`][^<]*["'`])[a-zA-Z0-9_.]+/i.test(line) ||
        /res\.send\s*\(\s*["']<[a-z0-9]+>.*["']\s*\+/i.test(line) ||
        /res\.send\s*\(\s*`.*<[a-z0-9]+>.*\$\{/i.test(line)
      );
    },
    explanation: "Unsanitized user-controlled data is rendered directly into the DOM or HTML response without proper encoding.",
    impact: "Execution of malicious JavaScript in victim browsers, leading to session hijacking, credential theft, DOM defacement, and phishing.",
    fix: "Use safe DOM APIs such as textContent or innerText, escape HTML entities, or use a sanitizer library like DOMPurify.",
    makeCorrection: (line) => {
      if (line.includes(".innerHTML")) {
        return line.replace(/\.innerHTML\s*=/g, ".textContent =");
      }
      if (line.includes("dangerouslySetInnerHTML")) {
        return line.replace(/__html:\s*([a-zA-Z0-9_.]+)/, "__html: DOMPurify.sanitize($1)");
      }
      if (line.includes("res.send")) {
        return line.replace(/res\.send\((.*)\)/, "res.type('html').send(escapeHtml($1))");
      }
      return line.replace(/document\.write\((.*)\)/, "document.body.append(document.createTextNode($1))");
    },
  },
  {
    name: "OS Command Injection",
    category: "Injection Flaws",
    severity: "Critical",
    cwe: "CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    owasp: "A03:2021-Injection",
    test: (line) => {
      return (
        /(?:exec|execSync|child_process\.exec|system|os\.system|popen)\s*\(\s*(?:`|["'].*\+.*["']|f["']|[a-zA-Z0-9_]+\s*\+)/i.test(line)
      );
    },
    explanation: "User input is concatenated into an OS shell execution string, allowing shell metacharacters (;, |, &&) to execute arbitrary commands.",
    impact: "Full server compromise, unauthorized file access, remote shell creation, and lateral network movement.",
    fix: "Use execFile or spawn with command and arguments separated into an array, without invoking a system shell.",
    makeCorrection: (line) => {
      if (line.includes("exec(")) {
        return line.replace(/exec\((["'].*?["'])\s*\+\s*([a-zA-Z0-9_.]+)/, "execFile($1, [$2]");
      }
      if (line.includes("os.system(")) {
        return line.replace(/os\.system\((.*)\)/, "subprocess.run(['command', arg], check=True)");
      }
      return "// Safe command execution with argument array\nconst { execFile } = require('child_process');\nexecFile('cmd', [userInput], callback);";
    },
  },
  {
    name: "Dangerous Code Evaluation (eval / Function)",
    category: "Security Misconfigurations",
    severity: "Critical",
    cwe: "CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')",
    owasp: "A03:2021-Injection",
    test: (line) => {
      return (
        /\beval\s*\(\s*(?!["'][^"']*["']\s*\))[a-zA-Z0-9_.]+/i.test(line) ||
        /new\s+Function\s*\(\s*.*[a-zA-Z0-9_.]+\s*\)/i.test(line)
      );
    },
    explanation: "Dynamic code execution via eval() or Function constructor on untrusted input allows arbitrary JavaScript/code execution.",
    impact: "Remote code execution, access to application memory, environment variables, and backend control.",
    fix: "Avoid eval() entirely. Use JSON.parse() for structured data or a dedicated expression parser with sandboxing.",
    makeCorrection: (line) => line.replace(/eval\(([^)]+)\)/, "JSON.parse($1)"),
  },
  {
    name: "Weak Password Hashing / Broken Cryptography",
    category: "Insecure Authentication",
    severity: "High",
    cwe: "CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
    owasp: "A02:2021-Cryptographic Failures",
    test: (line) => {
      return (
        /createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)/i.test(line) ||
        /hashlib\.(?:md5|sha1)\s*\(/i.test(line) ||
        /password.*==.*md5/i.test(line)
      );
    },
    explanation: "MD5 or SHA1 is used for cryptographic operations or password storage. These algorithms are vulnerable to collision attacks and brute-force cracking.",
    impact: "Rapid cracking of user passwords using rainbow tables and GPUs, leading to unauthorized account access.",
    fix: "Use modern adaptive hashing algorithms like bcrypt, Argon2, or PBKDF2 with salt for passwords, and SHA-256/SHA-512 for data integrity.",
    makeCorrection: (line) => {
      if (line.includes("createHash")) {
        return line.replace(/createHash\(["'](?:md5|sha1)["']\)/, "createHash('sha256') /* Or use bcrypt for passwords: await bcrypt.hash(password, 12) */");
      }
      if (line.includes("hashlib")) {
        return line.replace(/hashlib\.(?:md5|sha1)\(/, "hashlib.sha256(");
      }
      return "const hashedPassword = await bcrypt.hash(password, 12);";
    },
  },
  {
    name: "Hardcoded Admin Credentials / Insecure Authentication",
    category: "Insecure Authentication",
    severity: "Critical",
    cwe: "CWE-287: Improper Authentication",
    owasp: "A07:2021-Identification and Authentication Failures",
    test: (line) => {
      return (
        /(?:username|user|login)\s*===?\s*["']admin["']\s*&&\s*(?:password|pass|pwd)\s*===?\s*["'][^"']+["']/i.test(line) ||
        /(?:password|pass|pwd)\s*===?\s*["']admin123["']/i.test(line)
      );
    },
    explanation: "Hardcoded administrative credentials in application logic allow unauthorized users to gain administrative privileges without proper verification.",
    impact: "Complete authentication bypass and administrative takeover of the system.",
    fix: "Authenticate users against a secure database with hashed passwords and role-based access control.",
    makeCorrection: (line) => "const isValid = await verifyUserCredentials(username, password);",
  },
  {
    name: "Insecure TLS / Certificate Validation Disabled",
    category: "Security Misconfigurations",
    severity: "High",
    cwe: "CWE-295: Improper Certificate Validation",
    owasp: "A05:2021-Security Misconfiguration",
    test: (line) => {
      return (
        /rejectUnauthorized\s*:\s*false/i.test(line) ||
        /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0["']?/i.test(line) ||
        /ssl_verify\s*=\s*False/i.test(line) ||
        /verify\s*=\s*False/i.test(line)
      );
    },
    explanation: "TLS/SSL certificate validation is explicitly disabled, allowing connections to unverified or forged certificates.",
    impact: "Man-in-the-middle (MITM) attacks, enabling interception and tampering of encrypted traffic and credentials.",
    fix: "Enable strict TLS certificate validation (rejectUnauthorized: true or verify=True) in all environments.",
    makeCorrection: (line) => line.replace(/rejectUnauthorized\s*:\s*false/g, "rejectUnauthorized: true")
                                 .replace(/verify\s*=\s*False/g, "verify=True")
                                 .replace(/NODE_TLS_REJECT_UNAUTHORIZED.*0.*/g, "NODE_TLS_REJECT_UNAUTHORIZED = '1'"),
  },
  {
    name: "Path Traversal / Arbitrary File Read",
    category: "Injection Flaws",
    severity: "High",
    cwe: "CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    owasp: "A01:2021-Broken Access Control",
    test: (line) => {
      return (
        /fs\.(?:readFile|readFileSync|createReadStream)\s*\(\s*(?:req\.|params\.|query\.|body\.|path\.join\([^)]*req\.)/i.test(line) ||
        /res\.sendFile\s*\(\s*(?:req\.|params\.|query\.|path\.join\([^)]*req\.)/i.test(line) ||
        /open\s*\(\s*request\.(?:GET|POST|args|form)\[/i.test(line)
      );
    },
    explanation: "User-supplied file paths are accessed without canonicalization or validation against a directory root, allowing ../ traversal.",
    impact: "Attackers can read sensitive server files, configuration files (.env, /etc/passwd), and source code.",
    fix: "Validate filenames against an allowlist, strip traversal sequences (../), and resolve paths relative to a safe base directory.",
    makeCorrection: (line) => {
      return line.replace(/fs\.readFile\(([^,]+)/, "const safePath = path.resolve(SAFE_DIR, path.basename($1));\nfs.readFile(safePath");
    },
  },
  {
    name: "Sensitive Information Disclosure / Debug Leakage",
    category: "Information Disclosure",
    severity: "Medium",
    cwe: "CWE-209: Generation of Error Message Containing Sensitive Information",
    owasp: "A05:2021-Security Misconfiguration",
    test: (line) => {
      return (
        /res\.(?:send|json)\s*\(\s*\{\s*.*(?:stack|err\.stack|error:\s*err)\s*\}\s*\)/i.test(line) ||
        /console\.log\s*\(\s*.*(?:password|passwd|apiKey|token|secret|req\.body)\s*\)/i.test(line) ||
        /DEBUG\s*=\s*True/i.test(line)
      );
    },
    explanation: "Internal error stack traces or sensitive credentials/PII are logged or sent directly in API responses.",
    impact: "Leaks database schemas, file system paths, internal dependencies, and sensitive credentials to unauthorized clients.",
    fix: "Sanitize error responses in production to return generic error messages, and avoid logging sensitive parameters.",
    makeCorrection: (line) => {
      if (line.includes("err.stack") || line.includes("stack:")) {
        return line.replace(/stack:\s*err\.stack/g, "message: 'An internal error occurred'");
      }
      if (line.includes("console.log")) {
        return "// Sanitized logging - do not log raw sensitive credentials";
      }
      return line.replace(/DEBUG\s*=\s*True/, "DEBUG = os.getenv('DEBUG', 'False').lower() == 'true'");
    },
  },
  {
    name: "Permissive CORS Configuration",
    category: "Security Misconfigurations",
    severity: "Medium",
    cwe: "CWE-942: Permissive Cross-domain Policy with Untrusted Domains",
    owasp: "A05:2021-Security Misconfiguration",
    test: (line) => {
      return (
        /cors\s*\(\s*\{\s*origin\s*:\s*["']\*["']\s*,\s*credentials\s*:\s*true/i.test(line) ||
        /setHeader\s*\(\s*["']Access-Control-Allow-Origin["']\s*,\s*["']\*["']\s*\)/i.test(line)
      );
    },
    explanation: "CORS is configured to allow all origins ('*') while enabling credentials, allowing untrusted domains to make authenticated requests.",
    impact: "Malicious websites visited by authenticated users can send cross-origin requests and read private user data.",
    fix: "Specify an explicit list of trusted origin domains instead of wildcard '*' when credentials are required.",
    makeCorrection: (line) => line.replace(/origin\s*:\s*["']\*["']/g, "origin: ['https://yourdomain.com']"),
  },
];

// Scan source code with pattern matchers and static rules
function scanCode(code, { entropyEnabled = true } = {}) {
  if (!code || typeof code !== "string") {
    return { totalFindings: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, findings: [] };
  }

  const lines = code.split("\n");
  const findings = [];

  // 1. Scan Secret Rules
  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    const matches = [...code.matchAll(rule.regex)];
    for (const m of matches) {
      const lineNum = code.slice(0, m.index).split("\n").length;
      const originalLine = lines[lineNum - 1] || m[0];
      const vulnerableCode = extractCodeSnippet(lines, lineNum, 1);
      const correctedLine = rule.makeCorrection ? rule.makeCorrection(originalLine) : originalLine;
      const correctedCode = lines.slice(Math.max(0, lineNum - 2), lineNum - 1)
        .concat([correctedLine])
        .concat(lines.slice(lineNum, Math.min(lines.length, lineNum + 1)))
        .join("\n");

      findings.push({
        type: rule.name,
        category: rule.category || "Secrets Exposure",
        severity: rule.severity,
        line: lineNum,
        lineEnd: lineNum,
        vulnerableCode: vulnerableCode || originalLine,
        correctedCode: correctedCode || correctedLine,
        cwe: rule.cwe,
        owasp: rule.owasp,
        explanation: rule.explanation,
        impact: rule.impact,
        fix: rule.fix,
        confidence: 0.95,
        method: "pattern",
        matchPreview: maskSecret(m[0]),
      });
    }
  }

  // 2. Scan Code Vulnerability Rules
  lines.forEach((line, idx) => {
    const lineNum = idx + 1;
    for (const rule of CODE_RULES) {
      if (rule.test(line)) {
        const vulnerableCode = extractCodeSnippet(lines, lineNum, 1);
        const correctedLine = rule.makeCorrection ? rule.makeCorrection(line) : line;
        const correctedCode = lines.slice(Math.max(0, lineNum - 2), lineNum - 1)
          .concat([correctedLine])
          .concat(lines.slice(lineNum, Math.min(lines.length, lineNum + 1)))
          .join("\n");

        findings.push({
          type: rule.name,
          category: rule.category || "Injection Flaws",
          severity: rule.severity,
          line: lineNum,
          lineEnd: lineNum,
          vulnerableCode: vulnerableCode || line,
          correctedCode: correctedCode || correctedLine,
          cwe: rule.cwe,
          owasp: rule.owasp,
          explanation: rule.explanation,
          impact: rule.impact,
          fix: rule.fix,
          confidence: 0.92,
          method: "static",
          matchPreview: line.trim(),
        });
      }
    }
  });

  // 3. Scan Shannon Entropy if enabled
  if (entropyEnabled) {
    const stringLiteralRegex = /["']([A-Za-z0-9+/=_\-!@#$%^&*]{24,})["']/g;
    const matches = [...code.matchAll(stringLiteralRegex)];

    for (const m of matches) {
      const candidate = m[1];
      const entropy = shannonEntropy(candidate);
      if (entropy >= 4.2) {
        const lineNum = code.slice(0, m.index).split("\n").length;
        const originalLine = lines[lineNum - 1] || candidate;
        
        // Skip if already flagged by a secret pattern on the exact same line
        const alreadyFlagged = findings.some((f) => f.line === lineNum && f.category === "Secrets Exposure");
        if (!alreadyFlagged) {
          const vulnerableCode = extractCodeSnippet(lines, lineNum, 1);
          const correctedLine = originalLine.replace(candidate, "process.env.SECRET_TOKEN");
          const correctedCode = lines.slice(Math.max(0, lineNum - 2), lineNum - 1)
            .concat([correctedLine])
            .concat(lines.slice(lineNum, Math.min(lines.length, lineNum + 1)))
            .join("\n");

          findings.push({
            type: "High-Entropy Secret String",
            category: "Secrets Exposure",
            severity: entropy >= 4.6 ? "High" : "Medium",
            line: lineNum,
            lineEnd: lineNum,
            vulnerableCode: vulnerableCode || originalLine,
            correctedCode: correctedCode || correctedLine,
            cwe: "CWE-798: Use of Hard-coded Credentials",
            owasp: "A07:2021-Identification and Authentication Failures",
            explanation: `A high-entropy string (entropy score: ${entropy.toFixed(2)}) was detected. Random high-entropy strings typically represent embedded cryptographic tokens, API keys, or credentials.`,
            impact: "If exposed, this token could allow unauthorized parties to authenticate or bypass security controls.",
            fix: "Move this secret token into an environment variable and load it securely at runtime.",
            confidence: Math.min(0.9, entropy / 5.0),
            method: "entropy",
            matchPreview: maskSecret(candidate),
          });
        }
      }
    }
  }

  // Deduplicate findings by line & type
  const deduped = [];
  const seenKeys = new Set();
  for (const f of findings) {
    const key = `${f.line}-${f.type}`;
    if (!seenKeys.has(key)) {
      seenKeys.add(key);
      deduped.push(f);
    }
  }

  return {
    totalFindings: deduped.length,
    critical: deduped.filter((f) => f.severity === "Critical").length,
    high: deduped.filter((f) => f.severity === "High").length,
    medium: deduped.filter((f) => f.severity === "Medium").length,
    low: deduped.filter((f) => f.severity === "Low").length,
    info: deduped.filter((f) => f.severity === "Info").length,
    findings: deduped,
  };
}

module.exports = {
  scanCode,
  shannonEntropy,
  maskSecret,
  extractCodeSnippet,
};