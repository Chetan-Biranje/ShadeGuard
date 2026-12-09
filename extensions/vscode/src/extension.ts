import * as vscode from "vscode";
import { execFile } from "node:child_process";
import * as path from "node:path";

interface CliFinding {
  rule_id: string;
  title: string;
  severity: string;
  file_path?: string;
  line_start?: number;
}

function mapSeverity(sev: string): vscode.DiagnosticSeverity {
  switch (sev.toLowerCase()) {
    case "critical":
    case "high":
      return vscode.DiagnosticSeverity.Error;
    case "medium":
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

export function activate(context: vscode.ExtensionContext) {
  const diagnostics = vscode.languages.createDiagnosticCollection("shadeguard");
  context.subscriptions.push(diagnostics);

  const cmd = vscode.commands.registerCommand("shadeguard.scanWorkspace", () => {
    const folder = vscode.workspace.workspaceFolders?.[0];
    if (!folder) {
      vscode.window.showWarningMessage("Open a workspace folder before running ShadeGuard.");
      return;
    }
    const cliPath = vscode.workspace.getConfiguration("shadeguard").get<string>("cliPath", "shadeguard");
    const rootPath = folder.uri.fsPath;

    execFile(
      cliPath,
      ["scan", rootPath, "--format", "json", "--no-external"],
      { maxBuffer: 10 * 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err && !stdout) {
          vscode.window.showErrorMessage(`ShadeGuard CLI failed: ${stderr || err.message}`);
          return;
        }
        try {
          const parsed = JSON.parse(stdout) as { findings?: CliFinding[] };
          const byUri = new Map<string, vscode.Diagnostic[]>();
          for (const f of parsed.findings ?? []) {
            if (!f.file_path) continue;
            const fileUri = vscode.Uri.file(path.resolve(rootPath, f.file_path)).toString();
            const line = Math.max(0, (f.line_start ?? 1) - 1);
            const diag = new vscode.Diagnostic(
              new vscode.Range(line, 0, line, 120),
              `[ShadeGuard ${f.rule_id}] ${f.title}`,
              mapSeverity(f.severity),
            );
            diag.source = "ShadeGuard";
            const list = byUri.get(fileUri) ?? [];
            list.push(diag);
            byUri.set(fileUri, list);
          }
          diagnostics.clear();
          for (const [uriStr, list] of byUri.entries()) {
            diagnostics.set(vscode.Uri.parse(uriStr), list);
          }
          vscode.window.showInformationMessage(
            `ShadeGuard scan finished: ${(parsed.findings ?? []).length} findings.`,
          );
        } catch (parseErr) {
          vscode.window.showErrorMessage(`Failed to parse ShadeGuard output: ${String(parseErr)}`);
        }
      },
    );
  });

  context.subscriptions.push(cmd);
}

export function deactivate() {}
