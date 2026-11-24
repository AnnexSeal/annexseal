import type { HealResult, ValidationReport } from '@annexseal/core';

const isTty = typeof process !== 'undefined' && Boolean(process.stdout?.isTTY) && !process.env.NO_COLOR;
const c = {
  reset: isTty ? '\x1b[0m' : '',
  bold: isTty ? '\x1b[1m' : '',
  dim: isTty ? '\x1b[2m' : '',
  red: isTty ? '\x1b[31m' : '',
  green: isTty ? '\x1b[32m' : '',
  yellow: isTty ? '\x1b[33m' : '',
  cyan: isTty ? '\x1b[36m' : '',
};

export function formatValidationTerminal(report: ValidationReport, fileLabel: string): string {
  const statusBadge = report.compliant
    ? `${c.green}${c.bold}PASS (BSI TR-03183-2 v2.1.0 COMPLIANT)${c.reset}`
    : `${c.red}${c.bold}FAIL (${report.summary.errors} error(s), ${report.summary.warnings} warning(s))${c.reset}`;

  const lines: string[] = [
    `${c.cyan}${c.bold}AnnexSeal${c.reset} ${c.dim}— Zero-Egress EU CRA & BSI TR-03183-2 v2.1.0 Inspector${c.reset}`,
    `File:         ${fileLabel}`,
    `Format:       ${report.sourceFormat}  |  Profile: ${report.profile}`,
    `Score:        ${c.bold}${report.score} / 100${c.reset}  |  Status: ${statusBadge}`,
    `Inventory:    ${report.componentCount} component(s), ${report.dependencyEdgeCount} dependency edge(s), ${report.kevMatches.length} offline KEV/CVE match(es)`,
    `Auto-Fixable: ${report.summary.autoFixableCount} / ${report.findings.length} finding(s)`,
    '',
  ];

  if (report.findings.length === 0) {
    lines.push(`${c.green}All ${report.summary.totalRulesEvaluated} rules passed with zero findings.${c.reset}`);
    return lines.join('\n');
  }

  for (const f of report.findings.slice(0, 80)) {
    const sevColor = f.severity === 'error' ? c.red : f.severity === 'warning' ? c.yellow : c.cyan;
    const fixTag = f.autoFixable ? ` ${c.dim}[auto-fixable]${c.reset}` : '';
    const compTag = f.componentName ? ` ${c.bold}${f.componentName}${c.reset}` : '';
    lines.push(
      `  ${sevColor}${f.severity.toUpperCase().padEnd(7)}${c.reset} ${c.bold}${f.ruleId.padEnd(13)}${c.reset}${compTag} ${f.message}${fixTag}`,
    );
  }

  if (report.findings.length > 80) {
    lines.push(`  ${c.dim}... and ${report.findings.length - 80} more finding(s). Use --format json or --format sarif for full output.${c.reset}`);
  }

  if (report.summary.autoFixableCount > 0) {
    lines.push(
      '',
      `${c.cyan}Tip:${c.reset} Run ${c.bold}annexseal heal ${fileLabel} -o healed-sbom.json${c.reset} to deterministically auto-fix ${report.summary.autoFixableCount} finding(s) offline.`,
    );
  }

  return lines.join('\n');
}

export function formatValidationMarkdown(report: ValidationReport, fileLabel: string): string {
  const status = report.compliant ? 'PASS' : 'FAIL';
  const rows = report.findings
    .slice(0, 50)
    .map(
      (f) =>
        `| \`${f.ruleId}\` | **${f.severity.toUpperCase()}** | ${f.componentName ?? 'Document'} | ${f.message.replace(/\|/g, '\\|')} | ${f.autoFixable ? 'Yes' : 'Manual'} |`,
    )
    .join('\n');

  return [
    `## AnnexSeal EU CRA & BSI TR-03183-2 v2.1.0 Gate — **${status}** (${report.score}/100)`,
    '',
    `- **Input:** \`${fileLabel}\` (\`${report.sourceFormat}\`)`,
    `- **Components:** ${report.componentCount} | **Dependency Edges:** ${report.dependencyEdgeCount}`,
    `- **Errors:** ${report.summary.errors} | **Warnings:** ${report.summary.warnings} | **Auto-Fixable:** ${report.summary.autoFixableCount}`,
    `- **Offline KEV / CVE Matches:** ${report.kevMatches.length}`,
    '',
    report.findings.length > 0
      ? `| Rule | Severity | Target | Finding | Auto-Fix |\n| :--- | :---: | :--- | :--- | :---: |\n${rows}`
      : 'All 26 BSI TR-03183-2 v2.1.0 and EU CRA checks passed.',
  ].join('\n');
}

export function formatHealSummaryTerminal(result: HealResult, outputPath: string): string {
  const delta = result.afterReport.score - result.beforeReport.score;
  const sign = delta >= 0 ? '+' : '';
  return [
    `${c.green}${c.bold}AnnexSeal Auto-Heal Complete (0 bytes left this machine)${c.reset}`,
    `Target Format: ${result.targetFormat}`,
    `Score Uplift:  ${result.beforeReport.score}/100 -> ${c.bold}${result.afterReport.score}/100${c.reset} (${c.green}${sign}${delta} pts${c.reset})`,
    `Errors Fixed:  ${result.beforeReport.summary.errors} -> ${result.afterReport.summary.errors}`,
    `Lockfile Hits: ${result.lockfileMatchedCount} component(s) enriched`,
    `Heal Actions:  ${result.actions.length} deterministic fix(es) applied`,
    `Written To:    ${outputPath}`,
  ].join('\n');
}
