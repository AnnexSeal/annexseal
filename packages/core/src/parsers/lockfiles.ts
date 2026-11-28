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

function npmTarballUrl(name: string, version: string): string {
  const baseName = name.includes('/') ? name.split('/')[1]! : name;
  return `https://registry.npmjs.org/${name}/-/${baseName}-${version}.tgz`;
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
      const sha512Hex = entry.integrity?.startsWith('sha512-')
        ? base64ToHex(entry.integrity.slice('sha512-'.length))
        : undefined;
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

function parsePnpmLock(content: string): LockfilePackage[] {
  const results: LockfilePackage[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);
  let currentName = '';
  let currentVer = '';

  const flush = (integrity?: string) => {
    if (!currentName || !currentVer) return;
    const key = `${currentName}@${currentVer}`;
    if (seen.has(key)) return;
    seen.add(key);
    const sha512Hex = integrity?.startsWith('sha512-')
      ? base64ToHex(integrity.slice('sha512-'.length))
      : undefined;
    results.push({
      name: currentName,
      version: currentVer,
      ecosystem: 'npm',
      purl: encodeNpmPurl(currentName, currentVer),
      resolvedUrl: npmTarballUrl(currentName, currentVer),
      ...(integrity ? { integrity } : {}),
      ...(sha512Hex ? { sha512Hex } : {}),
    });
  };

  let inPackages = false;
  let pendingIntegrity: string | undefined;

  for (const line of lines) {
    if (/^packages\s*:/.test(line)) {
      inPackages = true;
      continue;
    }
    if (inPackages && /^\S/.test(line) && !line.startsWith('#')) {
      flush(pendingIntegrity);
      inPackages = false;
      currentName = '';
      currentVer = '';
      pendingIntegrity = undefined;
      continue;
    }
    if (!inPackages) continue;

    // pnpm v6/v9 keys: "  lodash@4.17.21:" or "  '@scope/pkg@1.2.3':" or "  /lodash/4.17.21:"
    const pkgHeader = line.match(/^\s{2}['"]?\/?((?:@[^/@\s]+\/)?[^/@\s(:]+)[@/]([0-9][^:\s'")]*)[^:]*:\s*$/);
    if (pkgHeader?.[1] && pkgHeader[2]) {
      flush(pendingIntegrity);
      currentName = pkgHeader[1];
      currentVer = pkgHeader[2].split('(')[0]!;
      pendingIntegrity = undefined;
      continue;
    }
    const integ = line.match(/integrity:\s*['"]?(sha(?:512|256)-[A-Za-z0-9+/=]+)['"]?/);
    if (integ?.[1]) {
      pendingIntegrity = integ[1];
    }
  }
  flush(pendingIntegrity);
  return results;
}

function parseYarnLock(content: string): LockfilePackage[] {
  const results: LockfilePackage[] = [];
  const seen = new Set<string>();
  const blocks = content.split(/\r?\n\r?\n+/);

  for (const block of blocks) {
    const header = block.split(/\r?\n/)[0]?.trim() ?? '';
    if (!header || header.startsWith('#') || header.startsWith('__metadata')) continue;
    const firstSpec = header.split(',')[0]?.trim().replace(/^["']|["':]+$/g, '') ?? '';
    const atIdx = firstSpec.lastIndexOf('@');
    if (atIdx <= 0) continue;
    const rawName = firstSpec.slice(0, atIdx).replace(/@npm$/, '');
    const version = block.match(/^\s+version:?\s+"?([^"\s]+)"?/m)?.[1];
    if (!rawName || !version) continue;

    const key = `${rawName}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const resolvedUrl = block.match(/^\s+resolved\s+"([^"]+)"/m)?.[1] ?? npmTarballUrl(rawName, version);
    const integrity = block.match(/^\s+integrity\s+"?(sha(?:512|256)-[A-Za-z0-9+/=]+)"?/m)?.[1];
    const sha512Hex = integrity?.startsWith('sha512-')
      ? base64ToHex(integrity.slice('sha512-'.length))
      : undefined;

    results.push({
      name: rawName,
      version,
      ecosystem: 'npm',
      purl: encodeNpmPurl(rawName, version),
      resolvedUrl,
      ...(integrity ? { integrity } : {}),
      ...(sha512Hex ? { sha512Hex } : {}),
    });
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

function parsePoetryOrUvLock(content: string): LockfilePackage[] {
  const blocks = content.split(/\[\[package\]\]/g).slice(1);
  const results: LockfilePackage[] = [];
  for (const block of blocks) {
    const name = block.match(/^\s*name\s*=\s*"([^"]+)"/m)?.[1];
    const version = block.match(/^\s*version\s*=\s*"([^"]+)"/m)?.[1];
    if (!name || !version) continue;
    const sha512Hex = block.match(/sha512:([a-f0-9]{128})/i)?.[1]?.toLowerCase();
    const sha256Hex = block.match(/sha256:([a-f0-9]{64})/i)?.[1]?.toLowerCase();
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

function parseComposerLock(content: string): LockfilePackage[] {
  const data = JSON.parse(content) as {
    packages?: Array<{
      name?: string;
      version?: string;
      dist?: { url?: string };
      license?: string[];
    }>;
  };
  const results: LockfilePackage[] = [];
  for (const p of data.packages ?? []) {
    if (!p.name || !p.version) continue;
    const ver = p.version.replace(/^v/, '');
    results.push({
      name: p.name,
      version: ver,
      ecosystem: 'composer',
      purl: `pkg:composer/${p.name}@${ver}`,
      ...(p.dist?.url ? { resolvedUrl: p.dist.url } : {}),
      ...(p.license?.[0] ? { license: p.license[0] } : {}),
    });
  }
  return results;
}

function parseGemfileLock(content: string): LockfilePackage[] {
  const results: LockfilePackage[] = [];
  const seen = new Set<string>();
  for (const line of content.split(/\r?\n/)) {
    const m = line.match(/^\s{4}([A-Za-z0-9._-]+)\s+\(([0-9][^\s)]*)\)/);
    if (!m?.[1] || !m[2]) continue;
    const key = `${m[1]}@${m[2]}`;
    if (seen.has(key)) continue;
    seen.add(key);
    results.push({
      name: m[1],
      version: m[2],
      ecosystem: 'gem',
      purl: `pkg:gem/${m[1]}@${m[2]}`,
      resolvedUrl: `https://rubygems.org/downloads/${m[1]}-${m[2]}.gem`,
    });
  }
  return results;
}

function parseNugetLock(content: string): LockfilePackage[] {
  const data = JSON.parse(content) as {
    dependencies?: Record<
      string,
      Record<string, { resolved?: string; contentHash?: string }>
    >;
  };
  const results: LockfilePackage[] = [];
  const seen = new Set<string>();
  for (const tfm of Object.values(data.dependencies ?? {})) {
    for (const [name, entry] of Object.entries(tfm)) {
      if (!entry.resolved) continue;
      const key = `${name.toLowerCase()}@${entry.resolved}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const sha512Hex = entry.contentHash ? base64ToHex(entry.contentHash) : undefined;
      results.push({
        name,
        version: entry.resolved,
        ecosystem: 'nuget',
        purl: `pkg:nuget/${name}@${entry.resolved}`,
        resolvedUrl: `https://api.nuget.org/v3-flatcontainer/${name.toLowerCase()}/${entry.resolved}/${name.toLowerCase()}.${entry.resolved}.nupkg`,
        ...(sha512Hex && sha512Hex.length === 128 ? { sha512Hex } : {}),
      });
    }
  }
  return results;
}

export function detectLockfileType(
  content: string,
  filenameHint?: string,
): Exclude<LockfileType, 'auto'> {
  const hint = (filenameHint ?? '').toLowerCase();
  if (hint.endsWith('package-lock.json')) return 'package-lock';
  if (hint.endsWith('pnpm-lock.yaml')) return 'pnpm-lock';
  if (hint.endsWith('yarn.lock')) return 'yarn-lock';
  if (hint.endsWith('cargo.lock')) return 'cargo-lock';
  if (hint.endsWith('poetry.lock')) return 'poetry-lock';
  if (hint.endsWith('uv.lock')) return 'uv-lock';
  if (hint.endsWith('go.sum')) return 'go-sum';
  if (hint.endsWith('pom.xml')) return 'pom-xml';
  if (hint.endsWith('composer.lock')) return 'composer-lock';
  if (hint.endsWith('gemfile.lock')) return 'gemfile-lock';
  if (hint.endsWith('packages.lock.json')) return 'nuget-lock';
  if (hint.includes('requirements') && hint.endsWith('.txt')) return 'requirements-txt';

  const trimmed = content.trim();
  if (trimmed.startsWith('{')) {
    if (trimmed.includes('"lockfileVersion"')) return 'package-lock';
    if (trimmed.includes('"contentHash"')) return 'nuget-lock';
    if (trimmed.includes('"packages-dev"') || trimmed.includes('"content-hash"')) return 'composer-lock';
  }
  if (/^lockfileVersion:/m.test(trimmed)) return 'pnpm-lock';
  if (trimmed.includes('# yarn lockfile') || trimmed.includes('__metadata:')) return 'yarn-lock';
  if (trimmed.includes('[[package]]')) {
    if (trimmed.includes('python-versions') || trimmed.includes('requires-dist') || trimmed.includes('sdist')) {
      return 'uv-lock';
    }
    return 'cargo-lock';
  }
  if (trimmed.includes('<dependency>') && trimmed.includes('<artifactId>')) return 'pom-xml';
  if (/^GEM\s*$/m.test(trimmed) && /^\s+specs:/m.test(trimmed)) return 'gemfile-lock';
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
    case 'pnpm-lock':
      return parsePnpmLock(content);
    case 'yarn-lock':
      return parseYarnLock(content);
    case 'cargo-lock':
      return parseCargoLock(content);
    case 'poetry-lock':
    case 'uv-lock':
      return parsePoetryOrUvLock(content);
    case 'go-sum':
      return parseGoSum(content);
    case 'pom-xml':
      return parsePomXml(content);
    case 'composer-lock':
      return parseComposerLock(content);
    case 'gemfile-lock':
      return parseGemfileLock(content);
    case 'nuget-lock':
      return parseNugetLock(content);
    case 'requirements-txt':
      return parseRequirementsTxt(content);
  }
}
