"use strict";

const vscode = require("vscode");
const { auditWorkflow, isWorkflowDocument } = require("./analyzer");

const BROWSER_TOOL_URL =
  "https://tlf2232003-lgtm.github.io/dev-finance-tools/gha-workflow-checker.html";

function activate(context) {
  const collection = vscode.languages.createDiagnosticCollection("gha-security-guard");
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBar.command = "ghaSecurityGuard.showAuditSummary";
  context.subscriptions.push(collection, statusBar);

  let lastResult = null;

  function analyzeDocument(doc) {
    if (!doc) {
      statusBar.hide();
      return;
    }
    const text = doc.getText();
    if (!isWorkflowDocument(doc.fileName, text)) {
      collection.delete(doc.uri);
      if (vscode.window.activeTextEditor && vscode.window.activeTextEditor.document === doc) {
        statusBar.hide();
      }
      return;
    }

    const result = auditWorkflow(text, doc.fileName);
    lastResult = result;

    const diagnostics = result.findings.map((f) => {
      const lineIdx = Math.max(0, Math.min(f.line - 1, doc.lineCount - 1));
      const lineObj = doc.lineAt(lineIdx);
      const sev =
        f.severity === "critical"
          ? vscode.DiagnosticSeverity.Error
          : vscode.DiagnosticSeverity.Warning;
      const diag = new vscode.Diagnostic(
        lineObj.range,
        "[" + f.ruleId + "] " + f.title + " — Fix: " + f.fixHint,
        sev
      );
      diag.source = "GHA Security Guard";
      diag.code = f.ruleId;
      return diag;
    });

    collection.set(doc.uri, diagnostics);

    if (vscode.window.activeTextEditor && vscode.window.activeTextEditor.document === doc) {
      statusBar.text =
        "$(shield) GHA Grade " +
        result.grade +
        " (" +
        result.criticalCount +
        "C/" +
        result.highCount +
        "H/" +
        result.warnCount +
        "W)";
      statusBar.tooltip =
        "GitHub Actions Security & CI-Cost Guard — Score " +
        result.score +
        "/100. Click for summary.";
      statusBar.show();
    }
  }

  context.subscriptions.push(
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      if (editor) analyzeDocument(editor.document);
      else statusBar.hide();
    }),
    vscode.workspace.onDidOpenTextDocument(analyzeDocument),
    vscode.workspace.onDidChangeTextDocument((e) => analyzeDocument(e.document)),
    vscode.workspace.onDidCloseTextDocument((doc) => collection.delete(doc.uri)),
    vscode.commands.registerCommand("ghaSecurityGuard.showAuditSummary", () => {
      const editor = vscode.window.activeTextEditor;
      if (editor) analyzeDocument(editor.document);
      if (!lastResult) {
        vscode.window.showInformationMessage(
          "Open a GitHub Actions workflow YAML file (.github/workflows/*.yml) to audit it."
        );
        return;
      }
      const msg =
        "GHA Security Guard — Grade " +
        lastResult.grade +
        " (" +
        lastResult.score +
        "/100) | Critical: " +
        lastResult.criticalCount +
        ", High: " +
        lastResult.highCount +
        ", Warn: " +
        lastResult.warnCount;
      vscode.window.showInformationMessage(msg, "Open Browser Checker").then((choice) => {
        if (choice === "Open Browser Checker") {
          vscode.env.openExternal(vscode.Uri.parse(BROWSER_TOOL_URL));
        }
      });
    }),
    vscode.commands.registerCommand("ghaSecurityGuard.openBrowserChecker", () => {
      vscode.env.openExternal(vscode.Uri.parse(BROWSER_TOOL_URL));
    })
  );

  if (vscode.window.activeTextEditor) {
    analyzeDocument(vscode.window.activeTextEditor.document);
  }
}

function deactivate() {}

module.exports = { activate, deactivate };
