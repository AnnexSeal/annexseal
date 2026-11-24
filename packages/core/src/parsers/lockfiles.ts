import type { LockfilePackage, LockfileType } from '../types.js';

function base64ToHex(b64: string): string | undefined {
  try {
    const clean = b64.trim();
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const bytes: number[] = [];
    let buffer = 0;
    let bits = 0;
    for (let i = 0; i < clean.length; i++) {
      const ch = clean[i]!;
      if (ch === '=') break;
      const val = alphabet.indexOf(ch);
      if (val === -1) continue;
      buffer = (buffer << 6) | val;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        bytes.push((buffer >> bits) & 0xff);
      }
    }
    return bytes.map((b) => b.toString(16).padStart(2, '0')).join('');
  } catch {
    return undefined;
  }
}

export function encodeNpmPurl(name: string, version: string): string {
  const encodedName = name.startsWith('@') ? name.replace('@', '%40') : name;
  return `pkg:npm/${encodedName}@${version}`;
}

function parsePackageLock(content: string): LockfilePackage[] {
  const data = JSON.parse(content) as {
    packages?: Record<
      string,
      {
        name?: string;
        version?: string;
        resolved?: string;
        integrity?: string;
        license?: string;
      }
    >;
    dependencies?: Record<
      string,
      {
        version?: string;
        resolved?: string;
        integrity?: string;
      }
    >;
  };

  const results: LockfilePackage[] = [];
  const seen = new Set<string>();

  if (data.packages && typeof data.packages === 'object') {
    for (const [pkgPath, entry] of Object.entries(data.packages)) {
      if (!pkgPath || !entry.version) continue;
      const nmIdx = pkgPath.lastIndexOf('node_modules/');
      const inferredName = nmIdx >= 0 ? pkgPath.slice(nmIdx + 'node_modules/'.length) : entry.name;
      if (!inferredName) continue;
      const key = `${inferredName}@${entry.version}`;
      if (seen.has(key)) continue;
      seen.add(key);

      let sha512Hex: string | undefined;
      let sha256Hex: string | undefined;
      if (entry.integrity?.startsWith('sha512-')) {
        sha512Hex = base64ToHex(entry.integrity.slice('sha512-'.length));
      } else if (entry.integrity?.startsWith('sha256-')) {
        sha256Hex = base64ToHex(entry.integrity.slice('sha256-'.length));
      }

      results.push({
        name: inferredName,
        version: entry.version,
        ecosystem: 'npm',
        purl: encodeNpmPurl(inferredName, entry.version),
        ...(entry.resolved ? { resolvedUrl: entry.resolved } : {}),
        ...(entry.integrity ? { integrity: entry.integrity } : {}),
        ...(sha512Hex ? { sha512Hex } : {}),
        ...(sha256Hex ? { sha256Hex } : {}),
        ...(entry.license ? { license: entry.license } : {}),
      });
    }
  } else if (data.dependencies && typeof data.dependencies === 'object') {
    for (const [name, entry] of Object.entries(data.dependencies)) {
      if (!entry.version) continue;
      let sha512Hex: string | undefined;
      if (entry.integrity?.startsWith('sha512-')) {
        sha512Hex = base64ToHex(entry.integrity.slice('sha512-'.length));
      }
      results.push({
        name,
        version: entry.version,
        ecosystem: 'npm',
        purl: encodeNpmPurl(name, entry.version),
        ...(entry.resolved ? { resolvedUrl: entry.resolved } : {}),
        ...(entry.integrity ? { integrity: entry.integrity } : {}),
        ...(sha512Hex ? { sha512Hex } : {}),
      });
    }
  }

  return results;
}

function parseCargoLock(content: string): LockfilePackage[] {
  const blocks = content.split(/\[\[package\]\]/g).slice(1);
  const results: LockfilePackage[] = [];
  for (const block of blocks) {
    const name = block.match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1];
    const version = block.match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1];
    const checksum = block.match(/^\s*checksum\s*=\s*"([a-f0-9]{64})"/im)?.[1];
    if (!name || !version) continue;
    results.push({
      name,
      version,
      ecosystem: 'cargo',
      purl: `pkg:cargo/${name}@${version}`,
      resolvedUrl: `https://crates.io/api/v1/crates/${name}/${version}/download`,
      ...(checksum ? { sha256Hex: checksum.toLowerCase() } : {}),
    });
  }
  return results;
}

function parseGoSum(content: string): LockfilePackage[] {
  const results: LockfilePackage[] = [];
  const seen = new Set<string>();
  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 3) continue;
    const mod = parts[0]!;
    const verRaw = parts[1]!;
    if (verRaw.endsWith('/go.mod')) continue;
    const version = verRaw.replace(/^v/, '');
    const key = `${mod}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const h1 = parts[2]!;
    const sha256Hex = h1.startsWith('h1:') ? base64ToHex(h1.slice(3)) : undefined;
    results.push({
      name: mod,
      version,
      ecosystem: 'golang',
      purl: `pkg:golang/${mod}@v${version}`,
      resolvedUrl: `https://proxy.golang.org/${mod}/@v/v${version}.zip`,
      ...(sha256Hex ? { sha256Hex } : {}),
    });
  }
  return results;
}

function parseRequirementsTxt(content: string): LockfilePackage[] {
  const results: LockfilePackage[] = [];
  const lines = content.replace(/\\\r?\n/g, ' ').split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.split('#')[0]?.trim() ?? '';
    if (!line || line.startsWith('-')) continue;
    const match = line.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9._+-]+)/);
    if (!match) continue;
    const name = match[1]!;
    const version = match[2]!;
    const sha512Hex = line.match(/--hash=sha512:([a-f0-9]{128})/i)?.[1]?.toLowerCase();
    const sha256Hex = line.match(/--hash=sha256:([a-f0-9]{64})/i)?.[1]?.toLowerCase();
    results.push({
      name,
      version,
      ecosystem: 'pypi',
      purl: `pkg:pypi/${name.toLowerCase()}@${version}`,
      resolvedUrl: `https://pypi.org/project/${name.toLowerCase()}/${version}/`,
      ...(sha512Hex ? { sha512Hex } : {}),
      ...(sha256Hex ? { sha256Hex } : {}),
    });
  }
  return results;
}

function parsePomXml(content: string): LockfilePackage[] {
  const results: LockfilePackage[] = [];
  const depRegex = /<dependency>([\s\S]*?)<\/dependency>/gi;
  let match: RegExpExecArray | null;
  while ((match = depRegex.exec(content)) !== null) {
    const block = match[1]!;
    const groupId = block.match(/<groupId>\s*([^<\s]+)\s*<\/groupId>/i)?.[1];
    const artifactId = block.match(/<artifactId>\s*([^<\s]+)\s*<\/artifactId>/i)?.[1];
    const version = block.match(/<version>\s*([^<\s$]+)\s*<\/version>/i)?.[1];
    if (!groupId || !artifactId || !version) continue;
    const groupPath = groupId.replace(/\./g, '/');
    results.push({
      name: `${groupId}:${artifactId}`,
      version,
      ecosystem: 'maven',
      purl: `pkg:maven/${groupId}/${artifactId}@${version}`,
      resolvedUrl: `https://repo1.maven.org/maven2/${groupPath}/${artifactId}/${version}/${artifactId}-${version}.jar`,
    });
  }
  return results;
}

export function detectLockfileType(content: string, filenameHint?: string): Exclude<LockfileType, 'auto'> {
  const hint = (filenameHint ?? '').toLowerCase();
  if (hint.endsWith('package-lock.json')) return 'package-lock';
  if (hint.endsWith('cargo.lock')) return 'cargo-lock';
  if (hint.endsWith('go.sum')) return 'go-sum';
  if (hint.endsWith('pom.xml')) return 'pom-xml';
  if (hint.includes('requirements') && hint.endsWith('.txt')) return 'requirements-txt';

  const trimmed = content.trim();
  if (trimmed.startsWith('{') && trimmed.includes('"lockfileVersion"')) return 'package-lock';
  if (trimmed.includes('[[package]]')) return 'cargo-lock';
  if (trimmed.includes('<dependency>') && trimmed.includes('<artifactId>')) return 'pom-xml';
  if (/^\S+\s+v\d+\.\d+\.\d+.*h1:/m.test(trimmed)) return 'go-sum';
  return 'requirements-txt';
}

export function parseLockfile(
  content: string,
  type: LockfileType = 'auto',
  filenameHint?: string,
): LockfilePackage[] {
  const resolvedType = type === 'auto' ? detectLockfileType(content, filenameHint) : type;
  switch (resolvedType) {
    case 'package-lock':
      return parsePackageLock(content);
    case 'cargo-lock':
      return parseCargoLock(content);
    case 'go-sum':
      return parseGoSum(content);
    case 'pom-xml':
      return parsePomXml(content);
    case 'requirements-txt':
      return parseRequirementsTxt(content);
  }
}
