import test, { mock } from 'node:test';
import assert from 'node:assert/strict';
import { sql, UpdateQueryResponse } from '@forge/sql';
import {
  buildLegacyPackageIdentity,
  buildScopedPackageLotId,
  normalizePurlPackageIdentity,
  normalizeRepositoryUrl,
  PINNED_PURL_SPEC_COMMIT,
  PINNED_PURL_TYPE_SPECS,
} from '../src/domain/packageIdentity';
import { ComponentLot, PackageIdentityKind, RegistryTrustLevel } from '../src/domain/types';
import { ValidationError } from '../src/domain/validation';
import {
  clearWorkspaceRecords,
  ConcurrentArtifactWinnerError,
  findPackageIdentitiesByRegistryAlias,
  findPackageIdentityByArtifactKey,
  getPackageIdentityForLot,
  PartialLotIdentityWriteError,
  upgradePackageRegistryTrust,
  upsertEdge,
  upsertLot,
  upsertLotWithIdentity,
  upsertPackageIdentity,
} from '../src/storage/repository';

const SHA256_A = 'a'.repeat(64);
const SHA256_B = 'b'.repeat(64);

interface LotMemRow {
  id: string;
  lot_code: string;
  part_number: string;
  part_name: string;
  supplier_id: string;
  firmware_version: string | null;
  status: 'CLEARED' | 'AT_RISK' | 'QUARANTINED';
  unit_count: number;
  unit_cost_usd: number;
  project_key: string;
}

interface PkgIdMemRow {
  lot_id: string;
  project_key: string;
  identity_kind: PackageIdentityKind;
  artifact_key_sha256: string;
  canonical_artifact_identity: string;
  canonical_purl: string | null;
  raw_purl: string | null;
  ecosystem: string;
  namespace: string | null;
  package_name: string;
  version_string: string | null;
  registry_origin: string;
  registry_trust: RegistryTrustLevel;
  digest_alg: string | null;
  digest_hex: string | null;
  qualifiers_json: string | null;
  registry_alias: string | null;
}

interface EdgeMemRow {
  edge_key: string;
  source_id: string;
  target_id: string;
  relation: string;
  project_key: string;
}

class PackageIdentityMemorySql {
  lots = new Map<string, LotMemRow>();
  identities = new Map<string, PkgIdMemRow>();
  edges = new Map<string, EdgeMemRow>();
  failNextIdentityInsert = false;
  failNextLosingLotDelete = false;
  simulateHashCollision = false;
  onBeforeIdentityInsert: ((lotId: string, scope: string, hash: string) => void) | null = null;

  private dupErr(msg: string): Error & { context: { debug: { code: string; errno: number; message: string } } } {
    const err = new Error(msg) as Error & { context: { debug: { code: string; errno: number; message: string } } };
    err.context = { debug: { code: 'ER_DUP_ENTRY', errno: 1062, message: msg } };
    return err;
  }

  private okUpdate(matched: number, changed = matched): { rows: UpdateQueryResponse } {
    return {
      rows: {
        affectedRows: changed,
        fieldCount: 0,
        info: `Rows matched: ${matched}  Changed: ${changed}  Warnings: 0`,
        insertId: 0,
        serverStatus: 2,
        warningStatus: 0,
      },
    };
  }

  prepare(statement: string) {
    const query = statement.replace(/\s+/g, ' ').trim();
    let params: unknown[] = [];
    const handle = {
      bindParams: (...args: unknown[]) => {
        params = args;
        return handle;
      },
      execute: async () => this.run(query, params),
    };
    return handle;
  }

  private run(query: string, params: unknown[]): { rows: unknown } {
    if (query.startsWith('SELECT project_key, lot_code, part_number FROM rt_component_lots WHERE id = ?')) {
      const row = this.lots.get(String(params[0]));
      return { rows: row ? [{ project_key: row.project_key, lot_code: row.lot_code, part_number: row.part_number }] : [] };
    }
    if (query.startsWith('SELECT project_key FROM rt_component_lots WHERE id = ?')) {
      const row = this.lots.get(String(params[0]));
      return { rows: row ? [{ project_key: row.project_key }] : [] };
    }
    if (query.startsWith('SELECT id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd FROM rt_component_lots WHERE id = ? AND project_key = ?')) {
      const [id, scope] = params;
      const row = this.lots.get(String(id));
      return { rows: row && row.project_key === String(scope) ? [row] : [] };
    }
    if (query.startsWith('INSERT INTO rt_component_lots')) {
      const [id, lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, project_key] = params;
      const key = String(id);
      if (this.lots.has(key)) throw this.dupErr(`Duplicate entry '${key}' for PRIMARY`);
      this.lots.set(key, {
        id: key,
        lot_code: String(lot_code),
        part_number: String(part_number),
        part_name: String(part_name),
        supplier_id: String(supplier_id),
        firmware_version: firmware_version ? String(firmware_version) : null,
        status: status as LotMemRow['status'],
        unit_count: Number(unit_count),
        unit_cost_usd: Number(unit_cost_usd),
        project_key: String(project_key),
      });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_component_lots SET lot_code = ?')) {
      const [lot_code, part_number, part_name, supplier_id, firmware_version, status, unit_count, unit_cost_usd, id, scope] = params;
      const row = this.lots.get(String(id));
      if (!row || row.project_key !== String(scope)) return this.okUpdate(0);
      row.lot_code = String(lot_code);
      row.part_number = String(part_number);
      row.part_name = String(part_name);
      row.supplier_id = String(supplier_id);
      row.firmware_version = firmware_version ? String(firmware_version) : null;
      row.status = status as LotMemRow['status'];
      row.unit_count = Number(unit_count);
      row.unit_cost_usd = Number(unit_cost_usd);
      return this.okUpdate(1);
    }
    if (query.startsWith('DELETE FROM rt_component_lots WHERE id = ? AND project_key = ?')) {
      if (this.failNextLosingLotDelete) {
        this.failNextLosingLotDelete = false;
        throw new Error('Simulated delete failure on losing lot cleanup');
      }
      const [lotId, scope] = params.map(String);
      const row = this.lots.get(lotId);
      if (row && row.project_key === scope) {
        this.lots.delete(lotId);
      }
      return { rows: [] };
    }
    if (query.startsWith('INSERT INTO rt_lot_edges')) {
      const [edge_key, source_id, target_id, relation, project_key] = params.map(String);
      if (this.edges.has(edge_key)) throw this.dupErr(edge_key);
      this.edges.set(edge_key, { edge_key, source_id, target_id, relation, project_key });
      return { rows: [] };
    }
    if (query.includes('FROM rt_package_identities WHERE project_key = ? AND artifact_key_sha256 = ?')) {
      const [scope, hash] = params.map(String);
      const found = Array.from(this.identities.values()).find(
        (r) => r.project_key === scope && (this.simulateHashCollision || r.artifact_key_sha256 === hash),
      );
      return { rows: found ? [found] : [] };
    }
    if (query.includes('FROM rt_package_identities WHERE project_key = ? AND registry_alias = ?')) {
      const [scope, alias] = params.map(String);
      const matches = Array.from(this.identities.values())
        .filter((r) => r.project_key === scope && r.registry_alias === alias)
        .sort((a, b) => a.lot_id.localeCompare(b.lot_id));
      return { rows: matches.slice(0, 101) };
    }
    if (query.startsWith('SELECT ecosystem, registry_origin, registry_trust FROM rt_package_identities WHERE lot_id = ? AND project_key = ?')) {
      const [lotId, scope] = params.map(String);
      const row = this.identities.get(lotId);
      return {
        rows:
          row && row.project_key === scope
            ? [{ ecosystem: row.ecosystem, registry_origin: row.registry_origin, registry_trust: row.registry_trust }]
            : [],
      };
    }
    if (query.includes('FROM rt_package_identities WHERE lot_id = ? AND project_key = ?')) {
      const [lotId, scope] = params.map(String);
      const row = this.identities.get(lotId);
      return { rows: row && row.project_key === scope ? [row] : [] };
    }
    if (query.startsWith('SELECT project_key, artifact_key_sha256, canonical_artifact_identity, registry_trust, digest_alg, digest_hex FROM rt_package_identities WHERE lot_id = ?')) {
      const row = this.identities.get(String(params[0]));
      return { rows: row ? [row] : [] };
    }
    if (query.startsWith('SELECT project_key, artifact_key_sha256, canonical_artifact_identity FROM rt_package_identities WHERE lot_id = ?')) {
      const row = this.identities.get(String(params[0]));
      return { rows: row ? [row] : [] };
    }
    if (query.startsWith('INSERT INTO rt_package_identities')) {
      const [
        lot_id,
        project_key,
        identity_kind,
        artifact_key_sha256,
        canonical_artifact_identity,
        canonical_purl,
        raw_purl,
        ecosystem,
        namespace,
        package_name,
        version_string,
        registry_origin,
        registry_trust,
        digest_alg,
        digest_hex,
        qualifiers_json,
        registry_alias,
      ] = params;
      const lotKey = String(lot_id);
      const scope = String(project_key);
      const hash = String(artifact_key_sha256);
      this.onBeforeIdentityInsert?.(lotKey, scope, hash);
      if (this.failNextIdentityInsert) {
        this.failNextIdentityInsert = false;
        throw new Error('Simulated TiDB timeout on rt_package_identities insert');
      }
      if (this.identities.has(lotKey)) throw this.dupErr(`Duplicate entry '${lotKey}' for PRIMARY`);
      for (const existing of this.identities.values()) {
        if (existing.project_key === scope && existing.artifact_key_sha256 === hash) {
          throw this.dupErr(`Duplicate entry '${scope}-${hash}' for uq_rt_pkg_id_proj_key`);
        }
      }
      this.identities.set(lotKey, {
        lot_id: lotKey,
        project_key: scope,
        identity_kind: identity_kind as PackageIdentityKind,
        artifact_key_sha256: hash,
        canonical_artifact_identity: String(canonical_artifact_identity),
        canonical_purl: canonical_purl === null ? null : String(canonical_purl),
        raw_purl: raw_purl === null ? null : String(raw_purl),
        ecosystem: String(ecosystem),
        namespace: namespace === null ? null : String(namespace),
        package_name: String(package_name),
        version_string: version_string === null ? null : String(version_string),
        registry_origin: String(registry_origin),
        registry_trust: registry_trust as RegistryTrustLevel,
        digest_alg: digest_alg === null ? null : String(digest_alg),
        digest_hex: digest_hex === null ? null : String(digest_hex),
        qualifiers_json: qualifiers_json === null ? null : String(qualifiers_json),
        registry_alias: registry_alias === null ? null : String(registry_alias),
      });
      return { rows: [] };
    }
    if (query.startsWith('UPDATE rt_package_identities SET canonical_purl = ?')) {
      const [canonical_purl, raw_purl, registry_trust, digest_alg, digest_hex, qualifiers_json, registry_alias, lotId, scope, hash] = params;
      const row = this.identities.get(String(lotId));
      if (!row || row.project_key !== String(scope) || row.artifact_key_sha256 !== String(hash)) {
        return this.okUpdate(0);
      }
      row.canonical_purl = canonical_purl === null ? null : String(canonical_purl);
      row.raw_purl = raw_purl === null ? null : String(raw_purl);
      row.registry_trust = registry_trust as RegistryTrustLevel;
      row.digest_alg = digest_alg === null ? null : String(digest_alg);
      row.digest_hex = digest_hex === null ? null : String(digest_hex);
      row.qualifiers_json = qualifiers_json === null ? null : String(qualifiers_json);
      row.registry_alias = registry_alias === null ? null : String(registry_alias);
      return this.okUpdate(1);
    }
    if (query.startsWith('UPDATE rt_package_identities SET registry_trust = ? WHERE lot_id = ? AND project_key = ? AND registry_trust = ?')) {
      const [trust, lotId, scope, expectedPrev] = params;
      const row = this.identities.get(String(lotId));
      if (!row || row.project_key !== String(scope) || row.registry_trust !== String(expectedPrev)) {
        return this.okUpdate(0);
      }
      row.registry_trust = trust as RegistryTrustLevel;
      return this.okUpdate(1);
    }
    if (query.startsWith('DELETE FROM ')) {
      const scope = String(params[0]);
      if (query.includes('rt_package_identities')) {
        for (const [k, v] of this.identities) if (v.project_key === scope) this.identities.delete(k);
      }
      if (query.includes('rt_component_lots')) {
        for (const [k, v] of this.lots) if (v.project_key === scope) this.lots.delete(k);
      }
      if (query.includes('rt_lot_edges')) {
        for (const [k, v] of this.edges) if (v.project_key === scope) this.edges.delete(k);
      }
      return { rows: [] };
    }
    return { rows: [] };
  }
}

test('Wave 3.2B.1: pinned purl-spec contract covers all 7 ecosystems and immutable release identity rules', () => {
  assert.equal(PINNED_PURL_SPEC_COMMIT, 'df21d206934757db4615b4887f83754cc3287459');
  assert.equal(PINNED_PURL_TYPE_SPECS.npm.namespaceCaseSensitive, true);
  assert.equal(PINNED_PURL_TYPE_SPECS.npm.nameCaseSensitive, true);
  assert.equal(PINNED_PURL_TYPE_SPECS.pypi.nameCaseSensitive, false);
  assert.equal(PINNED_PURL_TYPE_SPECS.maven.namespaceRequirement, 'required');
  assert.equal(PINNED_PURL_TYPE_SPECS.golang.namespaceRequirement, 'required');
  assert.equal(PINNED_PURL_TYPE_SPECS.nuget.nameCaseSensitive, true);
  assert.equal(PINNED_PURL_TYPE_SPECS.cargo.nameCaseSensitive, true);
  assert.equal(PINNED_PURL_TYPE_SPECS.oci.namespaceRequirement, 'prohibited');
  assert.equal(PINNED_PURL_TYPE_SPECS.oci.nameCaseSensitive, false);

  // Versionless PURLs rejected by default unless checksum digest identifies the release
  assert.throws(() => normalizePurlPackageIdentity('pkg:npm/lodash'), ValidationError);
  const digestPinnedVersionless = normalizePurlPackageIdentity(`pkg:npm/lodash?checksum=sha256:${SHA256_A}`);
  assert.equal(digestPinnedVersionless.versionString, null);
  assert.equal(digestPinnedVersionless.digestAlg, 'sha256');
  assert.equal(digestPinnedVersionless.digestHex, SHA256_A);

  // Truncated SHA-256 digests rejected everywhere
  assert.throws(() => normalizePurlPackageIdentity('pkg:npm/lodash@4.17.21?checksum=sha256:0123456789abcdef'), ValidationError);
  assert.throws(() => normalizePurlPackageIdentity('pkg:oci/debian@sha256:0123456789abcdef?arch=amd64'), ValidationError);

  // npm: legacy JSONStream != jsonstream, raw @ scope normalizes to %40, private mixed-case scope preserved
  const legacyUpper = normalizePurlPackageIdentity('pkg:npm/JSONStream@1.3.5');
  const legacyLower = normalizePurlPackageIdentity('pkg:npm/jsonstream@1.3.5');
  assert.notEqual(legacyUpper.artifactKeySha256, legacyLower.artifactKeySha256);
  assert.equal(legacyUpper.canonicalPurl, 'pkg:npm/JSONStream@1.3.5');
  assert.equal(legacyLower.canonicalPurl, 'pkg:npm/jsonstream@1.3.5');
  assert.equal(legacyUpper.registryAlias, legacyLower.registryAlias);

  const rawAtScope = normalizePurlPackageIdentity('pkg:npm/@myorg/pkg@1.0.0');
  const encAtScope = normalizePurlPackageIdentity('pkg:npm/%40myorg/pkg@1.0.0');
  assert.equal(rawAtScope.artifactKeySha256, encAtScope.artifactKeySha256);
  assert.equal(rawAtScope.canonicalPurl, 'pkg:npm/%40myorg/pkg@1.0.0');

  const privScopeUpper = normalizePurlPackageIdentity('pkg:npm/%40Corp/Pkg@1.0.0?repository_url=https://npm.internal');
  const privScopeLower = normalizePurlPackageIdentity('pkg:npm/%40Corp/pkg@1.0.0?repository_url=https://npm.internal');
  assert.notEqual(privScopeUpper.artifactKeySha256, privScopeLower.artifactKeySha256);

  // PyPI, Maven, Golang, NuGet, Cargo
  const pypiA = normalizePurlPackageIdentity('PKG:PYPI/Django_REST.Framework@3.14.0?file_name=Django-3.14.0.tar.gz');
  const pypiB = normalizePurlPackageIdentity('pkg:pypi/django-rest-framework@3.14.0?file_name=Django-3.14.0.tar.gz');
  assert.equal(pypiA.artifactKeySha256, pypiB.artifactKeySha256);

  const mavA = normalizePurlPackageIdentity('pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1');
  const mavJar = normalizePurlPackageIdentity('pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1?type=jar');
  const mavCase = normalizePurlPackageIdentity('pkg:maven/org.apache.xmlgraphics/Batik-Anim@1.9.1');
  const mavSources = normalizePurlPackageIdentity('pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1?classifier=sources');
  assert.equal(mavA.artifactKeySha256, mavJar.artifactKeySha256);
  assert.notEqual(mavA.artifactKeySha256, mavCase.artifactKeySha256);
  assert.notEqual(mavA.artifactKeySha256, mavSources.artifactKeySha256);

  const goUpper = normalizePurlPackageIdentity('pkg:golang/github.com/Org/Repo@v1.0.0#sub/Pkg');
  const goLower = normalizePurlPackageIdentity('pkg:golang/github.com/org/repo@v1.0.0#sub/Pkg');
  assert.notEqual(goUpper.artifactKeySha256, goLower.artifactKeySha256);
  assert.equal(goUpper.canonicalPurl, 'pkg:golang/github.com/org/repo@v1.0.0#sub/Pkg');
  assert.equal(goUpper.registryAlias, goLower.registryAlias);

  const nugA = normalizePurlPackageIdentity('pkg:nuget/EnterpriseLibrary.Common@6.0.1304');
  const nugB = normalizePurlPackageIdentity('pkg:nuget/enterpriselibrary.common@6.0.1304');
  assert.notEqual(nugA.artifactKeySha256, nugB.artifactKeySha256);
  assert.equal(nugA.registryAlias, nugB.registryAlias);

  const cargoDashCrates = normalizePurlPackageIdentity('pkg:cargo/foo-bar@1.0.0?repository_url=https://crates.io/');
  const cargoUnderCrates = normalizePurlPackageIdentity('pkg:cargo/foo_bar@1.0.0?repository_url=https://crates.io');
  assert.notEqual(cargoDashCrates.artifactKeySha256, cargoUnderCrates.artifactKeySha256);
  assert.equal(cargoDashCrates.registryAlias, cargoUnderCrates.registryAlias);

  // OCI: digest mandatory, mutable tags insufficient, contradictory checksum rejected, retagging merges cleanly, platforms stay distinct
  assert.throws(() => normalizePurlPackageIdentity('pkg:oci/library/debian@sha256:' + SHA256_A), ValidationError);
  assert.throws(() => normalizePurlPackageIdentity('pkg:oci/debian@latest?repository_url=docker.io/library/debian'), ValidationError);
  assert.throws(() => normalizePurlPackageIdentity('pkg:oci/debian?tag=latest&repository_url=docker.io/library/debian'), ValidationError);
  assert.throws(
    () => normalizePurlPackageIdentity(`pkg:oci/debian@sha256:${SHA256_A}?checksum=sha256:${SHA256_B}`),
    ValidationError,
  );

  const ociTag1 = normalizePurlPackageIdentity(
    `pkg:oci/Debian@SHA256:${SHA256_A.toUpperCase()}?tag=V1&repository_url=Docker.IO/Library/Debian&arch=amd64&os=linux&variant=v1`,
  );
  const ociTag2 = normalizePurlPackageIdentity(
    `pkg:oci/debian@sha256%3A${SHA256_A}?repository_url=docker.io%2Flibrary%2Fdebian&os=linux&arch=amd64&variant=v1&tag=v2`,
  );
  const ociUntagged = normalizePurlPackageIdentity(
    `pkg:oci/debian@sha256:${SHA256_A}?repository_url=docker.io/library/debian&arch=amd64&os=linux&variant=v1`,
  );
  const ociArm64 = normalizePurlPackageIdentity(
    `pkg:oci/debian@sha256:${SHA256_A}?repository_url=docker.io/library/debian&arch=arm64&os=linux&variant=v8&tag=V1`,
  );
  assert.equal(ociTag1.artifactKeySha256, ociTag2.artifactKeySha256);
  assert.equal(ociTag1.artifactKeySha256, ociUntagged.artifactKeySha256);
  assert.notEqual(ociTag1.artifactKeySha256, ociArm64.artifactKeySha256);
});

test('Wave 3.2B.1: hardened URL validation, HTTPS public origin rules, qualifiers, and column bounds', () => {
  assert.equal(normalizeRepositoryUrl('HTTPS://Registry.NPMJS.org:443/').normalizedUrl, 'https://registry.npmjs.org');
  for (const badUrl of [
    'javascript:alert(1)',
    'ftp://crates.io/crates',
    'file:///etc/passwd',
    'https://user:pass@crates.io',
    'https://crates.io?token=abc',
    'https://crates.io#frag',
    'https://crates.io/../evil',
    'npm.internal/../evil',
    'npm.internal//repo',
    'https://crates.io:0',
    'npm.internal:99999',
    'npm.internal:0',
    '..',
    '---',
    '999.999.999.999',
    '[bad-bracket]/repo',
    '[::1]/repo',
  ]) {
    assert.throws(() => normalizeRepositoryUrl(badUrl), ValidationError, `Expected failure for ${badUrl}`);
  }

  // Insecure HTTP and non-root paths must NOT elevate to CLAIMED_PUBLIC
  const httpNpm = normalizePurlPackageIdentity('pkg:npm/lodash@4.17.21?repository_url=http://registry.npmjs.org');
  const subPathCrates = normalizePurlPackageIdentity('pkg:cargo/rand@0.8.5?repository_url=https://crates.io/mirror-fake');
  const httpsCrates = normalizePurlPackageIdentity('pkg:cargo/rand@0.8.5?repository_url=https://crates.io/');
  assert.equal(httpNpm.registryTrust, 'CLAIMED_PRIVATE');
  assert.equal(subPathCrates.registryTrust, 'CLAIMED_PRIVATE');
  assert.equal(httpsCrates.registryTrust, 'CLAIMED_PUBLIC');
  assert.equal(subPathCrates.registryAlias, null);
  assert.ok(httpsCrates.registryAlias);

  // Qualifiers
  assert.throws(() => normalizePurlPackageIdentity('pkg:npm/lodash@4.17.21?tag=a&TAG=b'), ValidationError);
  assert.throws(() => normalizePurlPackageIdentity('pkg:npm/lodash@4.17.21?tag=%ZZ'), ValidationError);
  const droppedEmpty = normalizePurlPackageIdentity(
    `pkg:maven/g/a@1.0?classifier=&checksum=SHA256:${SHA256_A.toUpperCase()}`,
  );
  assert.equal(droppedEmpty.canonicalPurl, `pkg:maven/g/a@1.0?checksum=sha256%3A${SHA256_A}`);

  // Separate registry provenance from canonical_purl when disallowed
  const noRepoInPurl = normalizePurlPackageIdentity('pkg:npm/lodash@4.17.21?repository_url=https://npm.internal', {
    permitRepositoryUrlInCanonicalPurl: false,
  });
  assert.equal(noRepoInPurl.canonicalPurl, 'pkg:npm/lodash@4.17.21');
  assert.equal(noRepoInPurl.registryOrigin, 'https://npm.internal');

  // Column bounds enforced before SQL
  assert.throws(() => normalizePurlPackageIdentity(`pkg:golang/${'a'.repeat(256)}/repo@v1.0.0`), ValidationError);
  assert.throws(() => normalizePurlPackageIdentity(`pkg:npm/${'a'.repeat(256)}@1.0.0`), ValidationError);
  assert.throws(() => normalizePurlPackageIdentity(`pkg:npm/lodash@${'1'.repeat(129)}`), ValidationError);
  assert.throws(
    () =>
      normalizePurlPackageIdentity(
        `pkg:npm/${'a'.repeat(250)}/${'b'.repeat(250)}@1.0.0?repository_url=https://${'h'.repeat(100)}.internal`,
      ),
    ValidationError,
  );
});

test('Wave 3.2B.1.2: P0/P1 repository safety (lot corruption guard, monotonic trust, concurrent winners, column bounds)', async (t) => {
  const memSql = new PackageIdentityMemorySql();
  const prepareMock = mock.method(sql, 'prepare', (s: string) => memSql.prepare(s));
  t.after(() => prepareMock.mock.restore());

  // P0 #1: Existing LEGACY_COMPONENT and existing PURL lots reject re-binding BEFORE mutating rt_component_lots
  const legacyLot: ComponentLot = {
    id: 'lot-402',
    lotCode: 'REL-2610-402B',
    partNumber: '@acme/auth-jwt',
    partName: 'JWT Signature Verification SDK',
    supplierId: 'sup-apex',
    firmwareVersion: 'v4.2.1',
    status: 'QUARANTINED',
    unitCount: 420,
    unitCostUsd: 145,
  };
  await upsertLot(legacyLot, 'PROJA');
  await upsertEdge({ sourceId: 'sup-apex', targetId: 'lot-402', relation: 'SUPPLIES' }, 'PROJA');
  await upsertPackageIdentity('lot-402', buildLegacyPackageIdentity(legacyLot), 'PROJA');

  const foreignPurl = normalizePurlPackageIdentity('pkg:npm/evil-hijack@9.9.9');
  await assert.rejects(
    () =>
      upsertLotWithIdentity(
        {
          id: 'lot-402',
          lotCode: 'HIJACK-999',
          partNumber: 'evil-hijack',
          partName: 'Mutated Legacy Row',
          supplierId: 'sup-evil',
          firmwareVersion: '9.9.9',
          status: 'CLEARED',
          unitCount: 1,
          unitCostUsd: 1,
        },
        foreignPurl,
        'PROJA',
      ),
    ValidationError,
  );
  // Existing lot-402 must remain completely unchanged
  assert.equal(memSql.lots.get('lot-402')?.part_number, '@acme/auth-jwt');
  assert.equal(memSql.lots.get('lot-402')?.status, 'QUARANTINED');
  assert.equal(memSql.identities.get('lot-402')?.identity_kind, 'LEGACY_COMPONENT');

  // Un-backfilled legacy lot (in rt_component_lots only) also blocks PURL hijack
  await upsertLot({ ...legacyLot, id: 'lot-409', lotCode: 'REL-409', partNumber: '@acme/worker' }, 'PROJA');
  await assert.rejects(
    () =>
      upsertLotWithIdentity(
        { id: 'lot-409', lotCode: 'HIJACK-409', partNumber: 'evil-hijack', partName: 'Hijacked', supplierId: 'sup-evil', status: 'CLEARED', unitCount: 1, unitCostUsd: 1 },
        foreignPurl,
        'PROJA',
      ),
    ValidationError,
  );
  assert.equal(memSql.lots.get('lot-409')?.part_number, '@acme/worker');

  // P0 #1 for existing PURL lot
  const lodash = normalizePurlPackageIdentity('pkg:npm/lodash@4.17.21');
  const createdLodash = await upsertLotWithIdentity(
    { lotCode: 'PKG-LODASH', partNumber: 'lodash', partName: 'lodash 4.17.21', supplierId: 'sup-npm', firmwareVersion: '4.17.21', status: 'CLEARED', unitCount: 10, unitCostUsd: 1 },
    lodash,
    'PROJA',
  );
  assert.equal(createdLodash.resolution, 'CREATED');
  await assert.rejects(
    () =>
      upsertLotWithIdentity(
        { id: createdLodash.lot.id, lotCode: 'OVERWRITE', partNumber: 'evil-hijack', partName: 'Overwritten', supplierId: 'sup-x', firmwareVersion: '9.9.9', status: 'QUARANTINED', unitCount: 99, unitCostUsd: 99 },
        foreignPurl,
        'PROJA',
      ),
    ValidationError,
  );
  assert.equal(memSql.lots.get(createdLodash.lot.id)?.part_number, 'lodash');
  assert.equal(memSql.identities.get(createdLodash.lot.id)?.package_name, 'lodash');

  // P1 #3: Trust transitions UNKNOWN -> CLAIMED_PUBLIC -> VERIFIED_PUBLIC + monotonic downgrade rejection
  const cargoUnknown = normalizePurlPackageIdentity('pkg:cargo/rand@0.8.5');
  const createdUnknown = await upsertLotWithIdentity(
    { lotCode: 'PKG-RAND-UNK', partNumber: 'rand', partName: 'rand unknown', supplierId: 'sup-unk', firmwareVersion: '0.8.5', status: 'CLEARED', unitCount: 1, unitCostUsd: 1 },
    cargoUnknown,
    'PROJA',
  );
  await assert.rejects(
    () => upgradePackageRegistryTrust(createdUnknown.lot.id, 'PROJA', 'VERIFIED_PUBLIC'),
    ValidationError,
  );
  await assert.rejects(
    () => upgradePackageRegistryTrust(createdUnknown.lot.id, 'PROJA', 'CLAIMED_PUBLIC'),
    ValidationError,
  );
  await assert.rejects(
    () => upgradePackageRegistryTrust(createdUnknown.lot.id, 'PROJA', 'CLAIMED_PRIVATE'),
    ValidationError,
  );

  const cargoClaimedPub = normalizePurlPackageIdentity('pkg:cargo/rand@0.8.5?repository_url=https://crates.io');
  const createdClaimed = await upsertLotWithIdentity(
    { lotCode: 'PKG-RAND-PUB', partNumber: 'rand', partName: 'rand pub', supplierId: 'sup-crates', firmwareVersion: '0.8.5', status: 'CLEARED', unitCount: 1, unitCostUsd: 1 },
    cargoClaimedPub,
    'PROJA',
  );
  assert.notEqual(createdClaimed.identity.artifactKeySha256, createdUnknown.identity.artifactKeySha256);
  const verified = await upgradePackageRegistryTrust(createdClaimed.lot.id, 'PROJA', 'VERIFIED_PUBLIC');
  assert.ok(verified);
  assert.equal(verified.registryTrust, 'VERIFIED_PUBLIC');
  assert.equal(verified.artifactKeySha256, createdClaimed.identity.artifactKeySha256);

  // Downgrade must fail closed
  await assert.rejects(
    () => upgradePackageRegistryTrust(createdClaimed.lot.id, 'PROJA', 'CLAIMED_PUBLIC'),
    ValidationError,
  );
  await assert.rejects(
    () => upgradePackageRegistryTrust(createdClaimed.lot.id, 'PROJA', 'UNKNOWN'),
    ValidationError,
  );

  // P1 #4: Concurrent uq_rt_pkg_id_proj_key conflict across DIFFERENT lot IDs cleans up orphan & reconciles winner
  const racePkg = normalizePurlPackageIdentity('pkg:pypi/urllib3@2.2.2');
  let simulatedWinnerInjected = false;
  memSql.onBeforeIdentityInsert = (lotId, scope, hash) => {
    if (!simulatedWinnerInjected && lotId === 'lot-race-loser') {
      simulatedWinnerInjected = true;
      memSql.lots.set('lot-race-winner', {
        id: 'lot-race-winner',
        lot_code: 'PKG-URLLIB3',
        part_number: 'urllib3',
        part_name: 'urllib3 2.2.2',
        supplier_id: 'sup-pypi',
        firmware_version: '2.2.2',
        status: 'CLEARED',
        unit_count: 10,
        unit_cost_usd: 1,
        project_key: scope,
      });
      memSql.identities.set('lot-race-winner', {
        lot_id: 'lot-race-winner',
        project_key: scope,
        identity_kind: 'PURL',
        artifact_key_sha256: hash,
        canonical_artifact_identity: racePkg.canonicalArtifactIdentity,
        canonical_purl: racePkg.canonicalPurl,
        raw_purl: racePkg.rawPurl,
        ecosystem: racePkg.ecosystem,
        namespace: racePkg.namespace,
        package_name: racePkg.packageName,
        version_string: racePkg.versionString,
        registry_origin: racePkg.registryOrigin,
        registry_trust: racePkg.registryTrust,
        digest_alg: racePkg.digestAlg,
        digest_hex: racePkg.digestHex,
        qualifiers_json: racePkg.qualifiersJson,
        registry_alias: racePkg.registryAlias,
      });
    }
  };

  const raceLoserResult = await upsertLotWithIdentity(
    { id: 'lot-race-loser', lotCode: 'PKG-URLLIB3', partNumber: 'urllib3', partName: 'urllib3 2.2.2', supplierId: 'sup-pypi', firmwareVersion: '2.2.2', status: 'AT_RISK', unitCount: 20, unitCostUsd: 2 },
    racePkg,
    'PROJA',
  );
  memSql.onBeforeIdentityInsert = null;
  assert.equal(raceLoserResult.resolution, 'CONCURRENT_WINNER');
  assert.equal(raceLoserResult.lot.id, 'lot-race-winner');
  assert.equal(memSql.lots.has('lot-race-loser'), false);

  // Direct upsertPackageIdentity must reject cross-lot duplicate key with ConcurrentArtifactWinnerError
  await upsertLot({ ...legacyLot, id: 'lot-direct-lose', lotCode: 'DIR-LOSE', partNumber: 'urllib3' }, 'PROJA');
  await assert.rejects(
    () => upsertPackageIdentity('lot-direct-lose', racePkg, 'PROJA'),
    ConcurrentArtifactWinnerError,
  );

  // Orphan cleanup failure surfaces explicit PartialLotIdentityWriteError
  memSql.failNextLosingLotDelete = true;
  memSql.onBeforeIdentityInsert = (lotId, scope, hash) => {
    if (lotId === 'lot-cleanup-fail') {
      memSql.identities.set('lot-cleanup-win', {
        lot_id: 'lot-cleanup-win',
        project_key: scope,
        identity_kind: 'PURL',
        artifact_key_sha256: hash,
        canonical_artifact_identity: normalizePurlPackageIdentity('pkg:pypi/certifi@2024.7.4').canonicalArtifactIdentity,
        canonical_purl: 'pkg:pypi/certifi@2024.7.4',
        raw_purl: 'pkg:pypi/certifi@2024.7.4',
        ecosystem: 'pypi',
        namespace: null,
        package_name: 'certifi',
        version_string: '2024.7.4',
        registry_origin: 'UNSPECIFIED',
        registry_trust: 'UNKNOWN',
        digest_alg: null,
        digest_hex: null,
        qualifiers_json: null,
        registry_alias: null,
      });
    }
  };
  await assert.rejects(
    () =>
      upsertLotWithIdentity(
        { id: 'lot-cleanup-fail', lotCode: 'CERTIFI', partNumber: 'certifi', partName: 'certifi', supplierId: 'sup-pypi', firmwareVersion: '2024.7.4', status: 'CLEARED', unitCount: 1, unitCostUsd: 1 },
        normalizePurlPackageIdentity('pkg:pypi/certifi@2024.7.4'),
        'PROJA',
      ),
    PartialLotIdentityWriteError,
  );
  memSql.onBeforeIdentityInsert = null;

  // P1 #5: Repository column bounds enforced before SQL mutations
  const sqlSizeBefore = memSql.lots.size;
  await assert.rejects(
    () =>
      upsertLotWithIdentity(
        { lotCode: 'X'.repeat(65), partNumber: 'pkg', partName: 'pkg', supplierId: 'sup', status: 'CLEARED', unitCount: 1, unitCostUsd: 1 },
        normalizePurlPackageIdentity('pkg:npm/pkg@1.0.0'),
        'PROJA',
      ),
    ValidationError,
  );
  for (const badOverride of [
    { namespace: 'n'.repeat(256) },
    { versionString: 'v'.repeat(129) },
    { digestAlg: 'd'.repeat(25) },
    { digestHex: 'h'.repeat(129) },
    { registryAlias: 'r'.repeat(513) },
  ]) {
    await assert.rejects(
      () => upsertPackageIdentity(createdLodash.lot.id, { ...lodash, ...badOverride }, 'PROJA'),
      ValidationError,
    );
  }
  assert.equal(memSql.lots.size, sqlSizeBefore);

  // Partial write failure + retry reconciliation + workspace isolation
  const retryPkg = normalizePurlPackageIdentity('pkg:pypi/requests@2.32.0');
  const expectedRetryLotId = buildScopedPackageLotId('PROJA', retryPkg.canonicalArtifactIdentity);
  memSql.failNextIdentityInsert = true;
  await assert.rejects(
    () =>
      upsertLotWithIdentity(
        { lotCode: 'PKG-REQ-232', partNumber: 'requests', partName: 'requests 2.32.0', supplierId: 'sup-pypi', firmwareVersion: '2.32.0', status: 'CLEARED', unitCount: 100, unitCostUsd: 1 },
        retryPkg,
        'PROJA',
      ),
    PartialLotIdentityWriteError,
  );
  const reconciled = await upsertLotWithIdentity(
    { lotCode: 'PKG-REQ-232', partNumber: 'requests', partName: 'requests 2.32.0', supplierId: 'sup-pypi', firmwareVersion: '2.32.0', status: 'CLEARED', unitCount: 100, unitCostUsd: 1 },
    retryPkg,
    'PROJA',
  );
  assert.equal(reconciled.lot.id, expectedRetryLotId);
  assert.equal(reconciled.resolution, 'RECONCILED_PARTIAL');

  // Alias ambiguity + cross-project isolation + reset
  const npmUpper = normalizePurlPackageIdentity('pkg:npm/JSONStream@1.3.5');
  const npmLower = normalizePurlPackageIdentity('pkg:npm/jsonstream@1.3.5');
  await upsertLotWithIdentity(
    { lotCode: 'PKG-JSON-U', partNumber: 'JSONStream', partName: 'JSONStream', supplierId: 'sup-npm', firmwareVersion: '1.3.5', status: 'AT_RISK', unitCount: 1, unitCostUsd: 1 },
    npmUpper,
    'PROJA',
  );
  await upsertLotWithIdentity(
    { lotCode: 'PKG-JSON-L', partNumber: 'jsonstream', partName: 'jsonstream', supplierId: 'sup-npm', firmwareVersion: '1.3.5', status: 'CLEARED', unitCount: 1, unitCostUsd: 1 },
    npmLower,
    'PROJA',
  );
  const aliasSearch = await findPackageIdentitiesByRegistryAlias(npmUpper.registryAlias!, 'PROJA');
  assert.equal(aliasSearch.ambiguous, true);
  assert.equal(aliasSearch.matches.length, 2);

  memSql.simulateHashCollision = true;
  await assert.rejects(
    () => findPackageIdentityByArtifactKey(SHA256_B, '["purl:v1","cargo","UNSPECIFIED",null,"missing","1.0.0",[],null]', 'PROJA'),
    ValidationError,
  );
  memSql.simulateHashCollision = false;

  const projB = await upsertLotWithIdentity(
    { lotCode: 'PKG-REQ-232', partNumber: 'requests', partName: 'requests 2.32.0', supplierId: 'sup-pypi', firmwareVersion: '2.32.0', status: 'CLEARED', unitCount: 5, unitCostUsd: 1 },
    retryPkg,
    'PROJB',
  );
  await clearWorkspaceRecords('PROJA');
  assert.equal(await getPackageIdentityForLot(reconciled.lot.id, 'PROJA'), null);
  assert.ok(await getPackageIdentityForLot(projB.lot.id, 'PROJB'));
});
