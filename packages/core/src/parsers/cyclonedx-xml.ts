import type {
  CanonicalComponent,
  CanonicalContact,
  CanonicalDependency,
  CanonicalSbom,
  CanonicalTool,
  ExternalRef,
  HashEntry,
  PropertyEntry,
  SbomFormat,
} from '../types.js';

function decodeXmlEntities(str: string): string {
  return str
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&')
    .trim();
}

function getAttr(tag: string, name: string): string | undefined {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i');
  const m = tag.match(re);
  const val = m?.[1] ?? m?.[2];
  return val !== undefined ? decodeXmlEntities(val) : undefined;
}

function getFirstTagText(xml: string, tagName: string): string | undefined {
  const re = new RegExp(`<${tagName}\\b[^>]*>([\\s\\S]*?)<\\/${tagName}>`, 'i');
  const m = xml.match(re);
  return m?.[1] !== undefined ? decodeXmlEntities(m[1].replace(/<[^>]+>/g, '')) : undefined;
}

function getAllBlocks(xml: string, tagName: string): Array<{ openTag: string; inner: string }> {
  const results: Array<{ openTag: string; inner: string }> = [];
  const openRe = new RegExp(`<${tagName}\\b([^>]*?)(\\/?)>`, 'gi');
  const closeToken = `</${tagName}>`;
  let match: RegExpExecArray | null;
  let searchPos = 0;

  while (searchPos < xml.length) {
    openRe.lastIndex = searchPos;
    match = openRe.exec(xml);
    if (!match) break;
    const openTag = match[0];
    const selfClosing = match[2] === '/';
    if (selfClosing) {
      results.push({ openTag, inner: '' });
      searchPos = match.index + openTag.length;
      continue;
    }

    // Handle nested tags of same name (e.g. <component> inside <components> or <dependency>)
    let depth = 1;
    let cursor = match.index + openTag.length;
    const nestedRe = new RegExp(`<(\\/?)${tagName}\\b([^>]*?)(\\/?)>`, 'gi');
    nestedRe.lastIndex = cursor;
    let endIdx = -1;
    let innerMatch: RegExpExecArray | null;
    while ((innerMatch = nestedRe.exec(xml)) !== null) {
      if (innerMatch[1] === '/') {
        depth--;
        if (depth === 0) {
          endIdx = innerMatch.index;
          searchPos = innerMatch.index + innerMatch[0].length;
          break;
        }
      } else if (innerMatch[3] !== '/') {
        depth++;
      }
    }
    if (endIdx === -1) {
      const fallback = xml.indexOf(closeToken, cursor);
      if (fallback === -1) break;
      endIdx = fallback;
      searchPos = fallback + closeToken.length;
    }
    results.push({ openTag, inner: xml.slice(cursor, endIdx) });
  }

  return results;
}

function parseXmlOrg(blockXml?: string): CanonicalContact | undefined {
  if (!blockXml) return undefined;
  const name = getFirstTagText(blockXml, 'name');
  const email = getFirstTagText(blockXml, 'email');
  const url = getFirstTagText(blockXml, 'url');
  if (!name && !email && !url) return undefined;
  return {
    ...(name ? { name } : {}),
    ...(email ? { email } : {}),
    ...(url ? { url } : {}),
  };
}

function parseXmlComponent(openTag: string, inner: string, idx: number): CanonicalComponent {
  // Strip nested <components>...</components> before reading component's own fields
  const shallow = inner.replace(/<components\b[^>]*>[\s\S]*?<\/components>/gi, '');

  const type = getAttr(openTag, 'type') ?? 'library';
  const name = getFirstTagText(shallow, 'name') ?? '';
  const version = getFirstTagText(shallow, 'version') ?? '';
  const group = getFirstTagText(shallow, 'group');
  const purl = getFirstTagText(shallow, 'purl');
  const cpe = getFirstTagText(shallow, 'cpe');
  const description = getFirstTagText(shallow, 'description');
  const author = getFirstTagText(shallow, 'author') ?? getFirstTagText(shallow, 'publisher');
  const bomRef =
    getAttr(openTag, 'bom-ref') ||
    purl ||
    (name ? `${name}${version ? `@${version}` : ''}` : `xml-comp-${idx + 1}`);

  const supplierBlock = getAllBlocks(shallow, 'supplier')[0]?.inner;
  const supplier = parseXmlOrg(supplierBlock);

  const hashes: HashEntry[] = getAllBlocks(shallow, 'hash')
    .map((h) => ({
      alg: getAttr(h.openTag, 'alg') ?? '',
      content: decodeXmlEntities(h.inner),
    }))
    .filter((h) => h.alg && h.content);

  const licenses: string[] = [];
  for (const expr of getAllBlocks(shallow, 'expression')) {
    const t = decodeXmlEntities(expr.inner);
    if (t && !licenses.includes(t)) licenses.push(t);
  }
  for (const lic of getAllBlocks(shallow, 'license')) {
    const id = getFirstTagText(lic.inner, 'id') ?? getFirstTagText(lic.inner, 'name');
    if (id && !licenses.includes(id)) licenses.push(id);
  }

  const externalReferences: ExternalRef[] = getAllBlocks(shallow, 'reference')
    .map((r) => ({
      type: getAttr(r.openTag, 'type') ?? 'other',
      url: getFirstTagText(r.inner, 'url') ?? '',
    }))
    .filter((r) => r.url);

  const properties: PropertyEntry[] = getAllBlocks(shallow, 'property')
    .map((p) => ({
      name: getAttr(p.openTag, 'name') ?? '',
      value: decodeXmlEntities(p.inner),
    }))
    .filter((p) => p.name);

  return {
    bomRef,
    type,
    name,
    version,
    ...(group ? { group } : {}),
    ...(purl ? { purl } : {}),
    ...(cpe ? { cpe } : {}),
    ...(supplier ? { supplier } : {}),
    ...(author ? { author } : {}),
    licenses,
    hashes,
    externalReferences,
    properties,
    ...(description ? { description } : {}),
  };
}

export function parseCycloneDxXml(xml: string): CanonicalSbom {
  const bomMatch = xml.match(/<bom\b([^>]*)>/i);
  if (!bomMatch) {
    throw new Error('Invalid CycloneDX XML: missing root <bom> element.');
  }
  const bomOpen = bomMatch[0];
  const xmlns = getAttr(bomOpen, 'xmlns') ?? '';
  const versionAttr = getAttr(bomOpen, 'version');
  const serialNumber = getAttr(bomOpen, 'serialNumber');

  let specVersion = '1.4';
  let sourceFormat: SbomFormat = 'cyclonedx-1.4';
  const verMatch = xmlns.match(/bom\/(\d+\.\d+)/);
  if (verMatch?.[1]) {
    specVersion = verMatch[1];
    if (specVersion.startsWith('1.6') || specVersion.startsWith('1.7')) sourceFormat = 'cyclonedx-1.6';
    else if (specVersion.startsWith('1.5')) sourceFormat = 'cyclonedx-1.5';
    else if (specVersion.startsWith('1.4')) sourceFormat = 'cyclonedx-1.4';
    else sourceFormat = 'unknown';
  }

  const metaBlock = getAllBlocks(xml, 'metadata')[0]?.inner ?? '';
  const timestamp = getFirstTagText(metaBlock, 'timestamp');
  const creator =
    parseXmlOrg(getAllBlocks(metaBlock, 'supplier')[0]?.inner) ??
    parseXmlOrg(getAllBlocks(metaBlock, 'manufacture')[0]?.inner) ??
    parseXmlOrg(getAllBlocks(metaBlock, 'author')[0]?.inner);

  const tools: CanonicalTool[] = [];
  const toolsBlock = getAllBlocks(metaBlock, 'tools')[0]?.inner ?? '';
  for (const t of getAllBlocks(toolsBlock, 'tool')) {
    const name = getFirstTagText(t.inner, 'name');
    if (name) {
      const version = getFirstTagText(t.inner, 'version');
      const vendor = getFirstTagText(t.inner, 'vendor');
      tools.push({ name, ...(version ? { version } : {}), ...(vendor ? { vendor } : {}) });
    }
  }
  for (const tc of getAllBlocks(toolsBlock, 'component')) {
    const name = getFirstTagText(tc.inner, 'name');
    if (name) {
      const version = getFirstTagText(tc.inner, 'version');
      tools.push({ name, ...(version ? { version } : {}) });
    }
  }

  // Root metadata.component (outside <tools>)
  const metaWithoutTools = metaBlock.replace(/<tools\b[^>]*>[\s\S]*?<\/tools>/gi, '');
  const rootBlock = getAllBlocks(metaWithoutTools, 'component')[0];
  const rootComponent = rootBlock ? parseXmlComponent(rootBlock.openTag, rootBlock.inner, 0) : undefined;

  // Top-level <components> section (outside <metadata>)
  const xmlWithoutMeta = xml.replace(/<metadata\b[^>]*>[\s\S]*?<\/metadata>/gi, '');
  const componentsSection = getAllBlocks(xmlWithoutMeta, 'components')[0]?.inner ?? '';
  const components = getAllBlocks(componentsSection, 'component').map((c, idx) =>
    parseXmlComponent(c.openTag, c.inner, idx),
  );

  const depsSection = getAllBlocks(xmlWithoutMeta, 'dependencies')[0]?.inner ?? '';
  const dependencies: CanonicalDependency[] = [];
  for (const d of getAllBlocks(depsSection, 'dependency')) {
    const ref = getAttr(d.openTag, 'ref');
    if (!ref) continue;
    const dependsOn = getAllBlocks(d.inner, 'dependency')
      .map((child) => getAttr(child.openTag, 'ref'))
      .filter((x): x is string => Boolean(x));
    dependencies.push({ ref, dependsOn });
  }

  const metaProps = getAllBlocks(metaWithoutTools, 'property').map((p) => ({
    name: getAttr(p.openTag, 'name') ?? '',
    value: decodeXmlEntities(p.inner),
  }));
  const supportPeriodEnd = metaProps.find((p) => p.name === 'cra:support-period-end')?.value;
  const securityContact = rootComponent?.externalReferences.find(
    (r) => r.type === 'security-contact' || r.type === 'vulnerability-disclosure',
  )?.url;

  return {
    sourceFormat,
    specVersion,
    ...(serialNumber ? { serialNumber } : {}),
    version: versionAttr ? Number.parseInt(versionAttr, 10) || 1 : 1,
    ...(timestamp ? { timestamp } : {}),
    ...(creator ? { creator } : {}),
    tools,
    ...(rootComponent ? { rootComponent } : {}),
    components,
    dependencies,
    ...(supportPeriodEnd ? { supportPeriodEnd } : {}),
    ...(securityContact ? { securityContact } : {}),
  };
}
