import type {
  CanonicalComponent,
  CanonicalSbom,
  SbomDiffLicenseChange,
  SbomDiffResult,
  SbomDiffVersionChange,
} from '../types.js';
import { classifyLicenseExpression, isCopyleftEscalation } from '../validator/license-policy.js';
import { validateSbom } from '../validator/validate.js';
import { compareVersions } from '../vex/kev-index.js';

function componentIdentityKey(comp: CanonicalComponent): string {
  if (comp.purl) {
    // Strip @version and qualifiers so version bumps match the same package
    return comp.purl.split('@')[0]!.split('?')[0]!.toLowerCase();
  }
  const groupPrefix = comp.group ? `${comp.group.toLowerCase()}/` : '';
  return `${groupPrefix}${comp.name.toLowerCase()}`;
}

function componentNameKey(comp: CanonicalComponent): string {
  const groupPrefix = comp.group ? `${comp.group.toLowerCase()}/` : '';
  return `${groupPrefix}${comp.name.toLowerCase()}`;
}

export function diffSboms(
  before: CanonicalSbom,
  after: CanonicalSbom,
  beforeLabel = before.rootComponent ? `${before.rootComponent.name}@${before.rootComponent.version}` : 'baseline',
  afterLabel = after.rootComponent ? `${after.rootComponent.name}@${after.rootComponent.version}` : 'candidate',
): SbomDiffResult {
  const beforeReport = validateSbom(before);
  const afterReport = validateSbom(after);

  const beforeMap = new Map<string, CanonicalComponent>();
  const beforeByName = new Map<string, { key: string; comp: CanonicalComponent }>();
  for (const c of before.components) {
    const k = componentIdentityKey(c);
    beforeMap.set(k, c);
    beforeByName.set(componentNameKey(c), { key: k, comp: c });
  }

  const matchedBeforeKeys = new Set<string>();
  const added: CanonicalComponent[] = [];
  const removed: CanonicalComponent[] = [];
  const versionChanges: SbomDiffVersionChange[] = [];
  const licenseChanges: SbomDiffLicenseChange[] = [];
  let unchangedCount = 0;

  const afterEntries = new Map<string, CanonicalComponent>();
  for (const c of after.components) afterEntries.set(componentIdentityKey(c), c);

  for (const [key, afterComp] of afterEntries.entries()) {
    let beforeComp = beforeMap.get(key);
    let matchedKey = key;
    if (!beforeComp) {
      const byName = beforeByName.get(componentNameKey(afterComp));
      if (byName && !matchedBeforeKeys.has(byName.key)) {
        beforeComp = byName.comp;
        matchedKey = byName.key;
      }
    }
    if (!beforeComp) {
      added.push(afterComp);
      continue;
    }
    matchedBeforeKeys.add(matchedKey);

    if (beforeComp.version !== afterComp.version) {
      const cmp = compareVersions(beforeComp.version, afterComp.version);
      versionChanges.push({
        name: afterComp.name || key,
        key,
        beforeVersion: beforeComp.version || 'unknown',
        afterVersion: afterComp.version || 'unknown',
        direction: cmp < 0 ? 'upgraded' : cmp > 0 ? 'downgraded' : 'changed',
      });
    } else {
      unchangedCount++;
    }

    const beforeLicKey = [...beforeComp.licenses].sort().join(' | ');
    const afterLicKey = [...afterComp.licenses].sort().join(' | ');
    if (beforeLicKey !== afterLicKey) {
      const beforeRisk = classifyLicenseExpression(beforeComp.licenses);
      const afterRisk = classifyLicenseExpression(afterComp.licenses);
      licenseChanges.push({
        name: afterComp.name || key,
        key,
        beforeLicenses: beforeComp.licenses.length > 0 ? beforeComp.licenses : ['NOASSERTION'],
        afterLicenses: afterComp.licenses.length > 0 ? afterComp.licenses : ['NOASSERTION'],
        beforeRisk,
        afterRisk,
        copyleftEscalation: isCopyleftEscalation(beforeRisk, afterRisk),
      });
    }
  }

  for (const [key, beforeComp] of beforeMap.entries()) {
    if (!matchedBeforeKeys.has(key)) {
      removed.push(beforeComp);
    }
  }

  const beforeKevSet = new Set(beforeReport.kevMatches.map((m) => `${m.entry.cveId}::${m.componentName.toLowerCase()}`));
  const afterKevSet = new Set(afterReport.kevMatches.map((m) => `${m.entry.cveId}::${m.componentName.toLowerCase()}`));

  const newKevs = afterReport.kevMatches.filter(
    (m) => !beforeKevSet.has(`${m.entry.cveId}::${m.componentName.toLowerCase()}`),
  );
  const resolvedKevs = beforeReport.kevMatches.filter(
    (m) => !afterKevSet.has(`${m.entry.cveId}::${m.componentName.toLowerCase()}`),
  );

  const copyleftEscalations = licenseChanges.filter((l) => l.copyleftEscalation);
  const scoreDelta = afterReport.score - beforeReport.score;

  const mdLines = [
    `## AnnexSeal SBOM Release Diff: \`${beforeLabel}\` → \`${afterLabel}\``,
    '',
    `- **BSI v2.1.0 Score:** ${beforeReport.score}/100 → **${afterReport.score}/100** (${scoreDelta >= 0 ? '+' : ''}${scoreDelta} pts)`,
    `- **Components:** +${added.length} added • -${removed.length} removed • ${versionChanges.length} version change(s) • ${unchangedCount} unchanged`,
    `- **Vulnerability Drift:** ${newKevs.length} new KEV/CVE(s) • ${resolvedKevs.length} resolved KEV/CVE(s)`,
    `- **License Drift:** ${licenseChanges.length} change(s) • **${copyleftEscalations.length} copyleft escalation(s)**`,
    '',
  ];

  if (newKevs.length > 0) {
    mdLines.push('### New Vulnerabilities Introduced', '');
    for (const k of newKevs) {
      mdLines.push(`- **${k.entry.cveId}** (CVSS ${k.entry.cvss}) on \`${k.componentName}@${k.componentVersion}\` — ${k.entry.recommendedAction}`);
    }
    mdLines.push('');
  }

  if (copyleftEscalations.length > 0) {
    mdLines.push('### Copyleft License Escalations', '');
    for (const l of copyleftEscalations) {
      mdLines.push(`- **${l.name}**: \`${l.beforeLicenses.join(', ')}\` (${l.beforeRisk}) → \`${l.afterLicenses.join(', ')}\` (**${l.afterRisk}**)`);
    }
    mdLines.push('');
  }

  if (added.length > 0) {
    mdLines.push('### Added Components', '');
    for (const c of added.slice(0, 50)) {
      mdLines.push(`- \`${c.name}@${c.version || 'unknown'}\` (${c.licenses.join(', ') || 'NOASSERTION'})`);
    }
    mdLines.push('');
  }

  if (versionChanges.length > 0) {
    mdLines.push('### Version Changes', '');
    for (const v of versionChanges.slice(0, 50)) {
      mdLines.push(`- **${v.name}**: \`${v.beforeVersion}\` → \`${v.afterVersion}\` (${v.direction})`);
    }
    mdLines.push('');
  }

  if (removed.length > 0) {
    mdLines.push('### Removed Components', '');
    for (const c of removed.slice(0, 50)) {
      mdLines.push(`- \`${c.name}@${c.version || 'unknown'}\``);
    }
    mdLines.push('');
  }

  return {
    beforeLabel,
    afterLabel,
    beforeScore: beforeReport.score,
    afterScore: afterReport.score,
    scoreDelta,
    added,
    removed,
    versionChanges,
    unchangedCount,
    licenseChanges,
    copyleftEscalations,
    newKevs,
    resolvedKevs,
    markdown: mdLines.join('\n'),
  };
}
