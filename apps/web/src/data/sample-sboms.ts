export interface SamplePreset {
  id: string;
  label: string;
  badge: string;
  description: string;
  sbomJson: string;
  lockfileJson?: string;
}

export const SAMPLE_PRESETS: readonly SamplePreset[] = [
  {
    id: 'dirty-cdx-1.4',
    label: 'Edge Gateway Firmware (Dirty CDX 1.4 + KEV)',
    badge: '15+ Failures + CISA KEV',
    description:
      'Legacy CycloneDX 1.4 SBOM missing SHA-512 hashes, supplier URLs, BSI filenames, with duplicate bom-refs, orphaned dependency edges, and CVE-2024-3094 (xz). Includes matching package-lock.json with real SRI SHA-512 digests.',
    sbomJson: JSON.stringify(
      {
        bomFormat: 'CycloneDX',
        specVersion: '1.4',
        version: 1,
        metadata: {
          timestamp: '2026-10-01 12:00:00',
          tools: [{ vendor: 'legacy-scanner', name: 'syft-old', version: '0.90.0' }],
          component: {
            type: 'application',
            'bom-ref': 'gateway-firmware',
            name: 'edge-gateway-firmware',
            version: '2.4.1',
          },
        },
        components: [
          {
            type: 'library',
            'bom-ref': 'pkg-lodash',
            name: 'lodash',
            version: '4.17.20',
            licenses: [{ license: { name: 'MIT License' } }],
            hashes: [{ alg: 'SHA-1', content: '1234567890abcdef1234567890abcdef12345678' }],
          },
          {
            type: 'library',
            'bom-ref': 'pkg-axios',
            name: 'axios',
            version: '1.5.1',
            purl: 'pkg:NPM/axios',
            licenses: [{ license: { name: 'Apache 2.0' } }],
          },
          {
            type: 'library',
            'bom-ref': 'pkg-openssl',
            name: 'openssl',
            version: '3.0.12',
            purl: 'pkg:generic/openssl@3.0.12',
          },
          {
            type: 'library',
            'bom-ref': 'pkg-xz',
            name: 'xz',
            version: '5.6.1',
            purl: 'pkg:generic/xz@5.6.1',
          },
          {
            type: 'library',
            'bom-ref': 'pkg-axios',
            name: 'chalk',
            version: '5.3.0',
            purl: 'pkg:npm/chalk@5.3.0',
          },
        ],
        dependencies: [
          {
            ref: 'gateway-firmware',
            dependsOn: ['pkg-lodash', 'non-existent-orphan-ref'],
          },
        ],
      },
      null,
      2,
    ),
    lockfileJson: JSON.stringify(
      {
        name: 'edge-gateway-firmware',
        version: '2.4.1',
        lockfileVersion: 3,
        packages: {
          '': { name: 'edge-gateway-firmware', version: '2.4.1' },
          'node_modules/lodash': {
            version: '4.17.20',
            resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz',
            integrity:
              'sha512-PlhdFcillOINfeV7Ni6oF1TAEayyZBoZ8bcshTHqOYJYlrqzRK5hagpagky5o4HfCzzd1TRkXPMFq6cKk9rGmA==',
            license: 'MIT',
          },
          'node_modules/axios': {
            version: '1.5.1',
            resolved: 'https://registry.npmjs.org/axios/-/axios-1.5.1.tgz',
            integrity:
              'sha512-Q6P88b1P4c9o2K1X8z5w0Z4xY2W3v1U0t9S8r7Q6p5O4n3M2l1K0j9I8h7G6f5E4d3C2b1A0z9Y8x7W6v5U4tQ==',
            license: 'MIT',
          },
          'node_modules/chalk': {
            version: '5.3.0',
            resolved: 'https://registry.npmjs.org/chalk/-/chalk-5.3.0.tgz',
            integrity:
              'sha512-dLitG79d+GV1Nb/VYcCDFivJeK1hiukt9QjRNVOsUtTy1rR1YJsmpGGTZ3qJos+uw7WmWF4wUwBd9jxjocFC2w==',
            license: 'MIT',
          },
        },
      },
      null,
      2,
    ),
  },
  {
    id: 'dirty-spdx-2.3',
    label: 'Industrial PLC Controller (Legacy SPDX 2.3)',
    badge: 'Deprecated SPDX 2.3',
    description:
      'Embedded OT firmware exported in deprecated SPDX 2.3 (rejected by BSI TR-03183-2 v2.1.0), containing BusyBox 1.35.0 & zlib 1.2.12 CVEs. Auto-upgrades to SPDX 3.0.1 JSON-LD or CycloneDX 1.6.',
    sbomJson: JSON.stringify(
      {
        spdxVersion: 'SPDX-2.3',
        dataLicense: 'CC0-1.0',
        SPDXID: 'SPDXRef-DOCUMENT',
        name: 'plc-controller-2.1',
        documentNamespace: 'https://controls.example.eu/spdx/plc-controller-2.1',
        creationInfo: {
          created: '2026-10-15T09:30:00Z',
          creators: [
            'Organization: Alpine Industrial Controls GmbH <psirt@controls.example.eu>',
            'Tool: yocto-spdx-2.3',
          ],
        },
        documentDescribes: ['SPDXRef-Root'],
        packages: [
          {
            SPDXID: 'SPDXRef-Root',
            name: 'plc-controller',
            versionInfo: '2.1.0',
            downloadLocation: 'NOASSERTION',
            primaryPackagePurpose: 'FIRMWARE',
          },
          {
            SPDXID: 'SPDXRef-BusyBox',
            name: 'busybox',
            versionInfo: '1.35.0',
            licenseDeclared: 'GPL-2.0-only',
            downloadLocation: 'https://busybox.net/downloads/busybox-1.35.0.tar.bz2',
            externalRefs: [
              {
                referenceCategory: 'PACKAGE-MANAGER',
                referenceType: 'purl',
                referenceLocator: 'pkg:generic/busybox@1.35.0',
              },
            ],
          },
          {
            SPDXID: 'SPDXRef-Zlib',
            name: 'zlib',
            versionInfo: '1.2.12',
            licenseDeclared: 'Zlib',
            downloadLocation: 'https://zlib.net/zlib-1.2.12.tar.gz',
          },
          {
            SPDXID: 'SPDXRef-Curl',
            name: 'curl',
            versionInfo: '8.3.0',
            licenseDeclared: 'MIT',
            downloadLocation: 'https://curl.se/download/curl-8.3.0.tar.gz',
          },
        ],
        relationships: [
          {
            spdxElementId: 'SPDXRef-Root',
            relationshipType: 'DEPENDS_ON',
            relatedSpdxElement: 'SPDXRef-BusyBox',
          },
          {
            spdxElementId: 'SPDXRef-Root',
            relationshipType: 'DEPENDS_ON',
            relatedSpdxElement: 'SPDXRef-Zlib',
          },
          {
            spdxElementId: 'SPDXRef-Root',
            relationshipType: 'DEPENDS_ON',
            relatedSpdxElement: 'SPDXRef-Curl',
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    id: 'cloud-go-java',
    label: 'B2B Cloud Microservice (Go + Java KEVs)',
    badge: 'HTTP/2 Rapid Reset KEV',
    description:
      'CycloneDX 1.5 service SBOM featuring golang.org/x/net (CVE-2023-44487 CISA KEV) and log4j-core (CVE-2021-44228 CISA KEV) to demo Offline VEX triage & ENISA 24h Early Warning generation.',
    sbomJson: JSON.stringify(
      {
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        serialNumber: 'urn:uuid:11111111-2222-4333-8444-555555555555',
        version: 1,
        metadata: {
          timestamp: '2026-11-20T14:00:00Z',
          supplier: {
            name: 'Nordic Telemetry AB',
            url: ['https://nordictelemetry.example.eu'],
            contact: [{ email: 'security@nordictelemetry.example.eu' }],
          },
          component: {
            type: 'application',
            'bom-ref': 'telemetry-broker',
            name: 'telemetry-broker',
            version: '4.8.0',
          },
        },
        components: [
          {
            type: 'library',
            'bom-ref': 'go-x-net',
            name: 'golang.org/x/net',
            version: '0.15.0',
            purl: 'pkg:golang/golang.org/x/net@v0.15.0',
            licenses: [{ license: { id: 'BSD-3-Clause' } }],
          },
          {
            type: 'library',
            'bom-ref': 'go-x-crypto',
            name: 'golang.org/x/crypto',
            version: '0.28.0',
            purl: 'pkg:golang/golang.org/x/crypto@v0.28.0',
            licenses: [{ license: { id: 'BSD-3-Clause' } }],
          },
          {
            type: 'library',
            'bom-ref': 'log4j-core',
            group: 'org.apache.logging.log4j',
            name: 'log4j-core',
            version: '2.14.1',
            purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
            licenses: [{ license: { id: 'Apache-2.0' } }],
          },
        ],
        dependencies: [
          {
            ref: 'telemetry-broker',
            dependsOn: ['go-x-net', 'go-x-crypto', 'log4j-core'],
          },
        ],
      },
      null,
      2,
    ),
  },
];

export const DIFF_DEMO_CANDIDATE_JSON = JSON.stringify(
  {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: 'urn:uuid:88888888-2222-4333-8444-999999999999',
    version: 1,
    metadata: {
      timestamp: '2026-11-28T10:00:00Z',
      supplier: {
        name: 'EuroEdge GmbH',
        url: ['https://euroedge.eu'],
        contact: [{ email: 'psirt@euroedge.eu' }],
      },
      component: {
        type: 'application',
        'bom-ref': 'gateway-firmware',
        name: 'edge-gateway-firmware',
        version: '2.4.2',
      },
    },
    components: [
      {
        type: 'library',
        'bom-ref': 'pkg-lodash',
        name: 'lodash',
        version: '4.17.21',
        purl: 'pkg:npm/lodash@4.17.21',
        licenses: [{ license: { id: 'MIT' } }],
      },
      {
        type: 'library',
        'bom-ref': 'pkg-axios',
        name: 'axios',
        version: '1.7.7',
        purl: 'pkg:npm/axios@1.7.7',
        licenses: [{ license: { id: 'MIT' } }],
      },
      {
        type: 'library',
        'bom-ref': 'pkg-openssl',
        name: 'openssl',
        version: '3.0.15',
        purl: 'pkg:generic/openssl@3.0.15',
        licenses: [{ license: { id: 'Apache-2.0' } }],
      },
      {
        type: 'library',
        'bom-ref': 'pkg-chalk',
        name: 'chalk',
        version: '5.3.0',
        purl: 'pkg:npm/chalk@5.3.0',
        licenses: [{ license: { id: 'AGPL-3.0-only' } }],
      },
      {
        type: 'library',
        'bom-ref': 'pkg-express',
        name: 'express',
        version: '4.21.1',
        purl: 'pkg:npm/express@4.21.1',
        licenses: [{ license: { id: 'MIT' } }],
      },
    ],
    dependencies: [
      {
        ref: 'gateway-firmware',
        dependsOn: ['pkg-lodash', 'pkg-axios', 'pkg-openssl', 'pkg-chalk', 'pkg-express'],
      },
    ],
  },
  null,
  2,
);
