export const MAX_SBOM_UPLOAD_BYTES = 65_536;
export const SAMPLE_SBOM_FILENAME = 'sample-cyclonedx-1.5.json';
const SUPPORTED_CYCLONEDX_VERSIONS = new Set(['1.4', '1.5', '1.6']);

export interface ClientCycloneDxSummary {
  valid: boolean;
  error: string | null;
  byteLength: number;
  specVersion: string | null;
  componentCount: number;
  dependencyCount: number;
}

export function buildSampleCycloneDxSbomJson(): string {
  const randomPart =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `${Date.now().toString(16)}-4000-8000-000000000001`;
  return JSON.stringify(
    {
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      serialNumber: `urn:uuid:${randomPart}`,
      version: 1,
      metadata: {
        component: {
          type: 'application',
          name: 'sample-web-service',
          version: '1.0.0',
          'bom-ref': 'service-root',
        },
      },
      components: [
        {
          type: 'library',
          name: 'express',
          version: '4.19.2',
          purl: 'pkg:npm/express@4.19.2',
          'bom-ref': 'pkg-express-4.19.2',
        },
        {
          type: 'library',
          name: 'lodash',
          version: '4.17.21',
          purl: 'pkg:npm/lodash@4.17.21',
          'bom-ref': 'pkg-lodash-4.17.21',
        },
      ],
      dependencies: [
        {
          ref: 'service-root',
          dependsOn: ['pkg-express-4.19.2', 'pkg-lodash-4.17.21'],
        },
      ],
    },
    null,
    2,
  );
}

export function downloadSampleCycloneDxSbom(): void {
  const content = buildSampleCycloneDxSbomJson();
  const blob = new Blob([content], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = SAMPLE_SBOM_FILENAME;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function inspectClientCycloneDxSummary(rawText: string): ClientCycloneDxSummary {
  const byteLength = rawText ? new TextEncoder().encode(rawText).length : 0;
  const trimmed = rawText.trim();
  if (!trimmed) {
    return {
      valid: false,
      error: 'Select a CycloneDX JSON file or paste a valid CycloneDX 1.4–1.6 JSON payload.',
      byteLength,
      specVersion: null,
      componentCount: 0,
      dependencyCount: 0,
    };
  }
  if (byteLength > MAX_SBOM_UPLOAD_BYTES) {
    return {
      valid: false,
      error: `SBOM payload is ${byteLength.toLocaleString()} bytes, exceeding the ${MAX_SBOM_UPLOAD_BYTES.toLocaleString()}-byte (64 KB) limit. Split large manifests or trim non-essential metadata.`,
      byteLength,
      specVersion: null,
      componentCount: 0,
      dependencyCount: 0,
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return {
      valid: false,
      error: 'Invalid file: expected valid JSON. Check that the file is complete, unencrypted CycloneDX JSON.',
      byteLength,
      specVersion: null,
      componentCount: 0,
      dependencyCount: 0,
    };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      valid: false,
      error: 'Unsupported format: expected CycloneDX 1.4–1.6 JSON. Export a CycloneDX BOM JSON object.',
      byteLength,
      specVersion: null,
      componentCount: 0,
      dependencyCount: 0,
    };
  }
  const doc = parsed as Record<string, unknown>;
  if (
    doc.spdxVersion !== undefined ||
    doc.SPDXID !== undefined ||
    doc.bomFormat !== 'CycloneDX' ||
    typeof doc.specVersion !== 'string' ||
    !SUPPORTED_CYCLONEDX_VERSIONS.has(doc.specVersion)
  ) {
    return {
      valid: false,
      error: 'Unsupported format: expected CycloneDX 1.4–1.6 JSON. Export CycloneDX 1.4, 1.5, or 1.6 JSON (SPDX is not supported).',
      byteLength,
      specVersion: null,
      componentCount: 0,
      dependencyCount: 0,
    };
  }
  if (!Array.isArray(doc.components) || doc.components.length === 0) {
    return {
      valid: false,
      error: 'No packages found in this SBOM file. Include at least one entry in the "components" array.',
      byteLength,
      specVersion: doc.specVersion,
      componentCount: 0,
      dependencyCount: Array.isArray(doc.dependencies) ? doc.dependencies.length : 0,
    };
  }
  return {
    valid: true,
    error: null,
    byteLength,
    specVersion: doc.specVersion,
    componentCount: doc.components.length,
    dependencyCount: Array.isArray(doc.dependencies) ? doc.dependencies.length : 0,
  };
}

export function validateClientCycloneDxJson(rawText: string): string | null {
  return inspectClientCycloneDxSummary(rawText).error;
}
