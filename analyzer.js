"use strict";

const SEVERITY_ORDER = { critical: 3, high: 2, warn: 1 };

const UNTRUSTED_CONTEXTS = [
  "github\\.event\\.issue\\.title",
  "github\\.event\\.issue\\.body",
  "github\\.event\\.pull_request\\.title",
  "github\\.event\\.pull_request\\.body",
  "github\\.event\\.pull_request\\.head\\.label",
  "github\\.event\\.pull_request\\.head\\.ref",
  "github\\.event\\.comment\\.body",
  "github\\.event\\.review\\.body",
  "github\\.event\\.review_comment\\.body",
  "github\\.event\\.discussion\\.title",
  "github\\.event\\.discussion\\.body",
  "github\\.event\\.pages\\.[\\w.*\\[\\]]+\\.page_name",
  "github\\.event\\.commits\\.[\\w.*\\[\\]]+\\.message",
  "github\\.event\\.commits\\.[\\w.*\\[\\]]+\\.author\\.(?:name|email)",
  "github\\.event\\.head_commit\\.message",
  "github\\.event\\.head_commit\\.author\\.(?:name|email)",
  "github\\.event\\.workflow_run\\.head_branch",
  "github\\.event\\.workflow_run\\.head_commit\\.message",
  "github\\.head_ref",
];

const UNTRUSTED_EXPR_RE = new RegExp(
  "\\$\\{\\{\\s*[^}]*(?:" + UNTRUSTED_CONTEXTS.join("|") + ")[^}]*\\}\\}",
  "i"
);
const SECRETS_PRINT_RE =
  /(?:echo|printf|print|cat|curl|wget)\b[^\n]*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}/i;
const PIPE_TO_SHELL_RE =
  /(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ash|python3?|perl)\b/i;
const GITHUB_ENV_INJECT_RE = />>\s*["']?\$?\{?GITHUB_(?:ENV|PATH)\}?["']?/i;
const USES_ACTION_RE = /^\s*(?:-\s*)?uses\s*:\s*["']?([^"'#\s]+)["']?/;
const SHA40_RE = /^[0-9a-fA-F]{40}$/;
const EXPENSIVE_RUNNER_RE = /\b(macos-[a-z0-9.-]+|windows-[a-z0-9.-]+)\b/i;
const FLOATING_RUNNER_RE = /\b(ubuntu-latest|macos-latest|windows-latest)\b/i;
const SELF_HOSTED_RE = /\bself-hosted\b/i;
const DEP_INSTALL_RE =
  /\b(?:npm\s+(?:ci|install)|yarn\s+install|pnpm\s+install|pip3?\s+install|poetry\s+install|uv\s+sync|cargo\s+(?:build|test)|go\s+(?:build|test|mod\s+download)|mvn\s+|gradle\s+)\b/i;

const HARDCODED_SECRET_PATTERNS = [
  ["GitHub PAT", /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/],
  ["AWS Access Key", /\bAKIA[0-9A-Z]{16}\b/],
  ["Stripe Live Key", /\bsk_live_[A-Za-z0-9]{16,}\b/],
  ["Slack Token", /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/],
  ["Google API Key", /\bAIza[0-9A-Za-z\-_]{35}\b/],
  ["Private Key PEM", /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/],
];

function indentOf(line) {
  return line.length - line.replace(/^ +/, "").length;
}

function stripComment(line) {
  let inS = false;
  let inD = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inD) inS = !inS;
    else if (ch === '"' && !inS) inD = !inD;
    else if (ch === "#" && !inS && !inD) return line.slice(0, i);
  }
  return line;
}

function isWorkflowDocument(filePath, text) {
  const normalized = (filePath || "").replace(/\\/g, "/");
  if (/\.github\/workflows\/[^/]+\.ya?ml$/i.test(normalized)) {
    return true;
  }
  if (/\.ya?ml$/i.test(normalized) || !normalized) {
    return /^\s*on\s*:/m.test(text) && /^\s*jobs\s*:/m.test(text);
  }
  return false;
}

function extractRunBlocks(lines) {
  const result = [];
  let i = 0;
  while (i < lines.length) {
    const raw = lines[i];
    const stripped = stripComment(raw);
    const m = stripped.match(/^(\s*)(?:-\s*)?run\s*:\s*(.*)$/);
    if (m) {
      let baseIndent = m[1].length;
      if (raw.replace(/^ +/, "").startsWith("-")) baseIndent += 2;
      const rest = m[2].trim();
      if (["|", "|-", "|+", ">", ">-", ">+"].includes(rest)) {
        i++;
        let blockIndent = null;
        while (i < lines.length) {
          const nxt = lines[i];
          if (nxt.trim() === "") {
            i++;
            continue;
          }
          const curIndent = indentOf(nxt);
          if (blockIndent === null) {
            if (curIndent <= baseIndent) break;
            blockIndent = curIndent;
          } else if (curIndent < blockIndent) {
            break;
          }
          result.push({ line: i + 1, text: nxt.trimEnd() });
          i++;
        }
        continue;
      } else if (rest) {
        result.push({ line: i + 1, text: raw.trimEnd() });
      }
    }
    i++;
  }
  return result;
}

function parseJobs(lines) {
  const jobs = [];
  let jobsIndent = null;
  let inJobs = false;
  let jobKeyIndent = null;
  let current = null;

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNo = idx + 1;
    const raw = lines[idx];
    const clean = stripComment(raw).trimEnd();
    if (!clean.trim()) continue;
    const indent = indentOf(clean);

    if (!inJobs) {
      if (/^\s*jobs\s*:\s*$/.test(clean)) {
        inJobs = true;
        jobsIndent = indent;
      }
      continue;
    }

    if (jobsIndent !== null && indent <= jobsIndent && !clean.trimStart().startsWith("-")) {
      break;
    }

    if (jobKeyIndent === null && /^\s*[A-Za-z0-9_-]+\s*:\s*$/.test(clean)) {
      jobKeyIndent = indent;
    }

    if (jobKeyIndent !== null && indent === jobKeyIndent) {
      const jm = clean.match(/^\s*([A-Za-z0-9_-]+)\s*:\s*$/);
      if (jm) {
        if (current) jobs.push(current);
        current = { name: jm[1], line: lineNo, lines: [{ line: lineNo, text: raw }] };
        continue;
      }
    }

    if (current) {
      current.lines.push({ line: lineNo, text: raw });
    }
  }
  if (current) jobs.push(current);
  return jobs;
}

function computeGrade(findings) {
  let score = 100;
  for (const f of findings) {
    if (f.severity === "critical") score -= 25;
    else if (f.severity === "high") score -= 12;
    else score -= 5;
  }
  score = Math.max(0, score);
  const grade =
    score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";
  return { score, grade };
}

function auditWorkflow(text, filename = "workflow.yml") {
  const lines = text.split(/\r?\n/);
  const findings = [];
  const fullClean = lines.map(stripComment).join("\n");

  function add(ruleId, severity, category, line, title, message, snippet, fixHint) {
    findings.push({
      ruleId,
      severity,
      category,
      file: filename,
      line,
      title,
      message,
      snippet: (snippet || "").trim().slice(0, 140),
      fixHint,
    });
  }

  const hasPrTarget = /\bpull_request_target\b/.test(fullClean);
  const hasPrTrigger = /\bpull_request\b/.test(fullClean);
  const hasPushTrigger = /\bpush\b/.test(fullClean);
  const hasWorkflowRun = /\bworkflow_run\b/.test(fullClean);

  for (const { line, text: rawLine } of extractRunBlocks(lines)) {
    const clean = stripComment(rawLine);
    if (UNTRUSTED_EXPR_RE.test(clean)) {
      add(
        "GHA001",
        "critical",
        "security",
        line,
        "Script injection via untrusted GitHub event context",
        "Interpolating untrusted event fields directly inside run: allows arbitrary shell command execution.",
        rawLine,
        'Pass the value via an env: variable and quote "$VAR" in the shell.'
      );
    }
    if (SECRETS_PRINT_RE.test(clean)) {
      add(
        "GHA003",
        "critical",
        "security",
        line,
        "Secret interpolated directly in shell command",
        "Using secrets directly in echo/curl/run risks leaking secrets in logs or process lists.",
        rawLine,
        "Pass secrets via env: and never print or echo them."
      );
    }
    if (PIPE_TO_SHELL_RE.test(clean)) {
      add(
        "GHA004",
        "critical",
        "security",
        line,
        "Remote script piped directly to shell",
        "Piping curl/wget output directly into sh/bash enables supply-chain takeover.",
        rawLine,
        "Download the script, verify its SHA-256 checksum, then execute—or install a pinned package."
      );
    }
    if (GITHUB_ENV_INJECT_RE.test(clean) && UNTRUSTED_EXPR_RE.test(clean)) {
      add(
        "GHA006",
        "critical",
        "security",
        line,
        "GITHUB_ENV / GITHUB_PATH injection from untrusted input",
        "Writing untrusted event data into GITHUB_ENV or GITHUB_PATH lets attackers overwrite env vars or binaries.",
        rawLine,
        "Sanitize untrusted values and use a randomized heredoc delimiter."
      );
    }
  }

  if (hasPrTarget) {
    lines.forEach((raw, idx) => {
      const clean = stripComment(raw);
      if (/\bref\s*:\s*["']?\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}/.test(clean)) {
        add(
          "GHA002",
          "critical",
          "security",
          idx + 1,
          "Pwn request: pull_request_target checking out PR head",
          "Checking out untrusted fork code under pull_request_target exposes repository secrets and write permissions.",
          raw,
          "Use pull_request instead of pull_request_target, or never execute code from the PR head."
        );
      }
    });
  }

  if (hasPrTarget || hasWorkflowRun) {
    lines.forEach((raw, idx) => {
      const clean = stripComment(raw);
      if (/\bsecrets\s*:\s*inherit\b/.test(clean)) {
        add(
          "GHA005",
          "critical",
          "security",
          idx + 1,
          "Unrestricted secrets: inherit in privileged PR workflow",
          "Passing all repository secrets via secrets: inherit inside pull_request_target/workflow_run expands blast radius.",
          raw,
          "Pass only explicitly required secrets to trusted reusable workflows."
        );
      }
    });
  }

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const clean = stripComment(raw);
    const um = clean.match(USES_ACTION_RE);
    if (!um) continue;
    const target = um[1];
    const lineNo = i + 1;

    if (target.startsWith("docker://")) {
      if (!target.includes("@sha256:")) {
        add(
          "GHA012",
          "high",
          "security",
          lineNo,
          "Unpinned Docker action image",
          "Docker action is not pinned to an immutable @sha256: digest.",
          raw,
          "Pin Docker actions to a full digest: uses: docker://repo/image@sha256:<digest>."
        );
      }
    } else if (!target.startsWith("./")) {
      if (target.includes("@")) {
        const ref = target.slice(target.lastIndexOf("@") + 1);
        if (!SHA40_RE.test(ref)) {
          add(
            "GHA007",
            "high",
            "security",
            lineNo,
            "Third-party action not pinned to a full commit SHA",
            "Action uses a mutable tag/branch instead of a 40-character commit SHA.",
            raw,
            "Pin to a 40-char commit SHA with a version comment (e.g. uses: owner/repo@<40-char-sha> # v4)."
          );
        }
      } else {
        add(
          "GHA007",
          "high",
          "security",
          lineNo,
          "Action reference missing version or commit SHA",
          "Action has no @<sha> pin.",
          raw,
          "Pin every action to a full 40-character commit SHA."
        );
      }
    }

    if (target.startsWith("actions/checkout@")) {
      const stepIndent = indentOf(raw);
      let hasPersistFalse = false;
      let fetchDepthZeroLine = null;
      for (let j = i + 1; j < lines.length; j++) {
        const nxt = stripComment(lines[j]);
        if (!nxt.trim()) continue;
        const nxtIndent = indentOf(nxt);
        if (nxtIndent <= stepIndent || nxt.trimStart().startsWith("- ")) break;
        if (/\bpersist-credentials\s*:\s*false\b/i.test(nxt)) hasPersistFalse = true;
        if (/\bfetch-depth\s*:\s*0\b/.test(nxt)) fetchDepthZeroLine = j + 1;
      }
      if (!hasPersistFalse) {
        add(
          "GHA011",
          "high",
          "security",
          lineNo,
          "actions/checkout missing persist-credentials: false",
          "By default actions/checkout persists GITHUB_TOKEN inside .git/config for subsequent steps.",
          raw,
          "Add with: { persist-credentials: false } unless a later step pushes to git."
        );
      }
      if (fetchDepthZeroLine !== null) {
        add(
          "GHA018",
          "warn",
          "cost",
          fetchDepthZeroLine,
          "Full git history clone (fetch-depth: 0)",
          "Cloning full git history on every CI run slows checkouts and wastes runner minutes.",
          lines[fetchDepthZeroLine - 1],
          "Use shallow clones (default fetch-depth: 1) unless full history is strictly required."
        );
      }
    }
  }

  let hasTopPermissions = false;
  lines.forEach((raw, idx) => {
    const clean = stripComment(raw);
    if (/^permissions\s*:/.test(clean)) hasTopPermissions = true;
    if (/\bpermissions\s*:\s*write-all\b/.test(clean)) {
      add(
        "GHA008",
        "high",
        "security",
        idx + 1,
        "Overly broad permissions: write-all",
        "Granting write-all gives every job full write access across the repository.",
        raw,
        "Set permissions: { contents: read } at workflow top level and scope write permissions per job."
      );
    }
    if (/^\s*image\s*:\s*["']?[^\s"']+:latest["']?/.test(clean)) {
      add(
        "GHA012",
        "high",
        "security",
        idx + 1,
        "Unpinned :latest container image",
        "Using a mutable :latest container image breaks reproducibility.",
        raw,
        "Pin container images to a version tag and @sha256:<digest>."
      );
    }
    for (const [secretName, pat] of HARDCODED_SECRET_PATTERNS) {
      if (pat.test(clean)) {
        add(
          "GHA013",
          "high",
          "security",
          idx + 1,
          "Hardcoded " + secretName + " literal in workflow",
          "Detected a hardcoded " + secretName + " directly in workflow YAML.",
          raw.slice(0, 40) + " ...[REDACTED]",
          "Revoke the credential immediately and move it to GitHub Actions Secrets."
        );
      }
    }
    if (/\bcontinue-on-error\s*:\s*true\b/i.test(clean)) {
      add(
        "GHA019",
        "warn",
        "security",
        idx + 1,
        "Step or job ignores failures (continue-on-error: true)",
        "Setting continue-on-error: true can silently mask failing security or test checks.",
        raw,
        "Remove continue-on-error: true on security/test steps."
      );
    }
  });

  if (!hasTopPermissions && lines.length > 0) {
    add(
      "GHA009",
      "high",
      "security",
      1,
      "Missing top-level permissions: block",
      "Without top-level permissions:, GITHUB_TOKEN inherits broad repository defaults.",
      lines[0],
      "Add permissions: { contents: read } at the top level of the workflow."
    );
  }

  if (hasPrTrigger || hasPushTrigger) {
    const hasConc = /^\s*concurrency\s*:/m.test(fullClean);
    const hasCancel = /\bcancel-in-progress\s*:\s*true\b/i.test(fullClean);
    if (!(hasConc && hasCancel)) {
      add(
        "GHA016",
        "warn",
        "cost",
        1,
        "Missing concurrency with cancel-in-progress: true",
        "Rapid pushes run duplicate workflows simultaneously and waste CI runner minutes.",
        lines[0] || "",
        "Add concurrency: { group: ${{ github.workflow }}-${{ github.ref }}, cancel-in-progress: true }."
      );
    }
  }

  for (const job of parseJobs(lines)) {
    const jobText = job.lines.map((l) => stripComment(l.text)).join("\n");
    const hasTimeout = /\btimeout-minutes\s*:/.test(jobText);
    let runsOnLine = job.line;
    let runsOnRaw = job.lines[0] ? job.lines[0].text : "";
    let hasExpensive = false;
    let hasFloating = false;
    let hasSelfHosted = false;

    for (const l of job.lines) {
      const cl = stripComment(l.text);
      if (/\bruns-on\s*:/.test(cl)) {
        runsOnLine = l.line;
        runsOnRaw = l.text;
        if (EXPENSIVE_RUNNER_RE.test(cl)) hasExpensive = true;
        if (FLOATING_RUNNER_RE.test(cl)) hasFloating = true;
        if (SELF_HOSTED_RE.test(cl)) hasSelfHosted = true;
      } else if (SELF_HOSTED_RE.test(cl) && jobText.includes("runs-on")) {
        hasSelfHosted = true;
      }
    }

    if (hasSelfHosted && (hasPrTrigger || hasPrTarget)) {
      add(
        "GHA010",
        "high",
        "security",
        runsOnLine,
        "Self-hosted runner on pull request trigger (job " + job.name + ")",
        "Running untrusted pull request code on a self-hosted runner risks permanent host compromise.",
        runsOnRaw,
        "Use GitHub-hosted ephemeral runners for pull_request workflows."
      );
    }

    if (hasExpensive && !hasTimeout) {
      add(
        "GHA014",
        "high",
        "cost",
        runsOnLine,
        "Expensive macOS/Windows runner without timeout-minutes (job " + job.name + ")",
        "macOS bills at 10x and Windows at 2x Linux rates; without timeout-minutes a hung job burns up to 360 min.",
        runsOnRaw,
        "Set an explicit timeout-minutes: 20 (or lower) on every macOS/Windows job."
      );
    } else if (!hasTimeout) {
      add(
        "GHA015",
        "warn",
        "cost",
        job.line,
        "Job " + job.name + " missing timeout-minutes",
        "Default timeout is 360 minutes, risking runaway CI bills on hung jobs.",
        job.lines[0] ? job.lines[0].text : "",
        "Add timeout-minutes: 15 (or an appropriate upper bound) to this job."
      );
    }

    if (hasFloating) {
      add(
        "GHA020",
        "warn",
        "cost",
        runsOnLine,
        "Floating *-latest runner tag on job " + job.name,
        "Floating runner tags silently roll OS versions and cause unexpected CI breakage.",
        runsOnRaw,
        "Pin to an explicit runner version (e.g. ubuntu-24.04, macos-14, windows-2022)."
      );
    }

    const depLine = job.lines.find((l) => DEP_INSTALL_RE.test(stripComment(l.text)));
    if (depLine) {
      const hasCache =
        /actions\/cache@/.test(jobText) ||
        /\bcache\s*:\s*["']?[a-z0-9_-]+/i.test(jobText) ||
        /enable-cache\s*:\s*true/i.test(jobText);
      if (!hasCache) {
        add(
          "GHA017",
          "warn",
          "cost",
          depLine.line,
          "Dependency installation without caching (job " + job.name + ")",
          "Re-downloading packages on every run adds minutes to each build and increases CI spend.",
          depLine.text,
          "Enable built-in cache: on setup-node/setup-python/setup-go or add actions/cache."
        );
      }
    }
  }

  findings.sort(
    (a, b) =>
      (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0) ||
      a.line - b.line ||
      a.ruleId.localeCompare(b.ruleId)
  );
  const { score, grade } = computeGrade(findings);
  return {
    file: filename,
    findings,
    score,
    grade,
    criticalCount: findings.filter((f) => f.severity === "critical").length,
    highCount: findings.filter((f) => f.severity === "high").length,
    warnCount: findings.filter((f) => f.severity === "warn").length,
  };
}

module.exports = { auditWorkflow, isWorkflowDocument, computeGrade };
