import test from 'node:test';
import assert from 'node:assert/strict';
import {
  compareSemver,
  evaluateCycloneDxPackageFinding,
  evaluateSupportedVersRange,
  exactVersionMatches,
  parseStrictSemver,
} from '../src/domain/versionMatcher';

test('Wave 4.3B: strict SemVer 2.0.0 parsing and ordering', () => {
  const v1 = parseStrictSemver('1.2.3');
  const v1Beta = parseStrictSemver('1.2.3-beta.1');
  const v1Beta2 = parseStrictSemver('1.2.3-beta.2');
  const v2 = parseStrictSemver('2.0.0');
  assert.ok(v1 && v1Beta && v1Beta2 && v2);
  assert.equal(compareSemver(v1Beta, v1Beta2), -1);
  assert.equal(compareSemver(v1Beta2, v1), -1);
  assert.equal(compareSemver(v1, v2), -1);
  assert.equal(parseStrictSemver('v1.2.3', false), null);
  assert.equal(parseStrictSemver('v1.2.3', true)?.major, 1);
  assert.equal(parseStrictSemver('1.2.03'), null);
});

test('Wave 4.3B: vers-spec range matching for npm/golang/cargo and UNKNOWN fallback for unsupported ecosystems', () => {
  assert.equal(evaluateSupportedVersRange('npm', '1.4.0', 'vers:npm/>=1.0.0|<2.0.0'), 'MATCH');
  assert.equal(evaluateSupportedVersRange('npm', '2.0.0', 'vers:npm/>=1.0.0|<2.0.0'), 'NO_MATCH');
  assert.equal(evaluateSupportedVersRange('npm', '0.9.9', 'vers:npm/>=1.0.0|<2.0.0'), 'NO_MATCH');
  assert.equal(evaluateSupportedVersRange('npm', '2.1.0', 'vers:npm/>=1.0.0|<1.5.0|>=2.0.0|<2.2.0'), 'MATCH');
  assert.equal(evaluateSupportedVersRange('npm', '1.7.0', 'vers:npm/>=1.0.0|<1.5.0|>=2.0.0|<2.2.0'), 'NO_MATCH');
  assert.equal(evaluateSupportedVersRange('golang', 'v1.2.3', 'vers:golang/<v1.2.5'), 'MATCH');
  assert.equal(evaluateSupportedVersRange('cargo', '0.4.2', 'vers:cargo/>=0.4.0|<=0.4.5'), 'MATCH');

  // Unsupported ecosystems, non-vers strings, or malformed ranges fail safely to UNSUPPORTED (-> UNKNOWN)
  assert.equal(evaluateSupportedVersRange('pypi', '1.0.post1', 'vers:pypi/<2.0'), 'UNSUPPORTED');
  assert.equal(evaluateSupportedVersRange('maven', '2.14.1', 'vers:maven/<2.15.0'), 'UNSUPPORTED');
  assert.equal(evaluateSupportedVersRange('nuget', '1.0.0.1', 'vers:nuget/<2.0.0'), 'UNSUPPORTED');
  assert.equal(evaluateSupportedVersRange('oci', 'sha256:' + 'a'.repeat(64), 'vers:oci/>=1.0.0'), 'UNSUPPORTED');
  assert.equal(evaluateSupportedVersRange('npm', '1.0.0', '^1.0.0'), 'UNSUPPORTED');
  assert.equal(evaluateSupportedVersRange('npm', '1.5.0', 'vers:npm/<2.0.0|>=1.0.0'), 'UNSUPPORTED');
  assert.equal(evaluateSupportedVersRange('npm', '1.5.0', 'vers:cargo/<2.0.0'), 'UNSUPPORTED');

  assert.equal(exactVersionMatches('pypi', 'Requests-2.31', 'requests-2.31'), true);
  assert.equal(exactVersionMatches('npm', '4.17.20', '4.17.20'), true);
  assert.equal(exactVersionMatches('npm', '4.17.20', '4.17.21'), false);
});

test('Wave 4.3B: separates applicability from remediation and preserves strict domain rules', () => {
  // 1. vers: lower bound must NEVER automatically become a verified fixed version
  const versOnlyFix = evaluateCycloneDxPackageFinding({
    ecosystem: 'npm',
    installedVersion: '4.17.20',
    versions: [
      { version: null, range: 'vers:npm/<4.17.21', status: 'affected' },
      { version: null, range: 'vers:npm/>=4.17.21', status: 'unaffected' },
    ],
    analysisState: null,
    recommendationText: 'Upgrade lodash to >=4.17.21',
  });
  assert.equal(versOnlyFix.applicabilityStatus, 'AFFECTED');
  assert.equal(versOnlyFix.matchConfidence, 'RANGE_EVALUATED');
  assert.equal(versOnlyFix.fixedVersion, null);
  assert.equal(versOnlyFix.fixProvenance, 'UNVERIFIED_RECOMMENDATION');

  // 2. Explicit unambiguous unaffected exact version strictly newer than installed -> VERIFIED_ADVISORY_FIELD
  const exactUpgradeFix = evaluateCycloneDxPackageFinding({
    ecosystem: 'npm',
    installedVersion: '4.17.20',
    versions: [
      { version: '4.17.20', range: null, status: 'affected' },
      { version: '4.17.21', range: null, status: 'unaffected' },
    ],
    analysisState: null,
    recommendationText: null,
  });
  assert.equal(exactUpgradeFix.applicabilityStatus, 'AFFECTED');
  assert.equal(exactUpgradeFix.matchConfidence, 'EXACT_PURL_VERSION');
  assert.equal(exactUpgradeFix.fixedVersion, '4.17.21');
  assert.equal(exactUpgradeFix.fixProvenance, 'VERIFIED_ADVISORY_FIELD');

  // 3. NOT_AFFECTED is NEVER automatically relabeled FIXED when installed matches unaffected
  const unaffectedPkg = evaluateCycloneDxPackageFinding({
    ecosystem: 'npm',
    installedVersion: '4.17.21',
    versions: [
      { version: null, range: 'vers:npm/<4.17.21', status: 'affected' },
      { version: null, range: 'vers:npm/>=4.17.21', status: 'unaffected' },
    ],
    analysisState: null,
    recommendationText: null,
  });
  assert.equal(unaffectedPkg.applicabilityStatus, 'NOT_AFFECTED');

  // 4. VEX resolved sets FIXED on that instance without converting NOT_AFFECTED globally or contradicting affected
  const vexResolved = evaluateCycloneDxPackageFinding({
    ecosystem: 'npm',
    installedVersion: '4.17.21',
    versions: [{ version: '4.17.21', range: null, status: 'unaffected' }],
    analysisState: 'resolved',
    recommendationText: null,
  });
  assert.equal(vexResolved.applicabilityStatus, 'FIXED');
  assert.equal(vexResolved.evidenceSource, 'CYCLONEDX_VEX');

  // Contradiction: VEX says resolved while versions[] says installed version is still affected -> UNKNOWN
  const vexContradiction = evaluateCycloneDxPackageFinding({
    ecosystem: 'npm',
    installedVersion: '4.17.20',
    versions: [{ version: '4.17.20', range: null, status: 'affected' }],
    analysisState: 'resolved',
    recommendationText: null,
  });
  assert.equal(vexContradiction.applicabilityStatus, 'UNKNOWN');
  assert.equal(vexContradiction.matchConfidence, 'INSUFFICIENT_DATA');

  // 5. Missing affected versions & unsupported ecosystem ranges produce UNKNOWN, never clean
  const missingVersions = evaluateCycloneDxPackageFinding({
    ecosystem: 'npm',
    installedVersion: '1.0.0',
    versions: [],
    analysisState: null,
    recommendationText: null,
  });
  assert.equal(missingVersions.applicabilityStatus, 'UNKNOWN');
  assert.equal(missingVersions.matchConfidence, 'INSUFFICIENT_DATA');
  assert.equal(missingVersions.fixProvenance, 'NONE');

  const unsupportedPypiRange = evaluateCycloneDxPackageFinding({
    ecosystem: 'pypi',
    installedVersion: '2.28.1',
    versions: [{ version: null, range: 'vers:pypi/<2.31.0', status: 'affected' }],
    analysisState: null,
    recommendationText: null,
  });
  assert.equal(unsupportedPypiRange.applicabilityStatus, 'UNKNOWN');

  // Older unaffected pre-bug version must NEVER surface as fixedVersion upgrade
  const preBugVersion = evaluateCycloneDxPackageFinding({
    ecosystem: 'npm',
    installedVersion: '1.5.0',
    versions: [
      { version: '0.9.0', range: null, status: 'unaffected' },
      { version: '1.5.0', range: null, status: 'affected' },
    ],
    analysisState: null,
    recommendationText: null,
  });
  assert.equal(preBugVersion.applicabilityStatus, 'AFFECTED');
  assert.equal(preBugVersion.fixedVersion, null);
  assert.equal(preBugVersion.fixProvenance, 'NONE');

  // Wave 4.3C: installedVersion === null with vers-only affected range must NEVER promote pre-bug unaffected version
  const nullInstalledPreBug = evaluateCycloneDxPackageFinding({
    ecosystem: 'npm',
    installedVersion: null,
    versions: [
      { version: null, range: 'vers:npm/>=1.0.0|<2.0.0', status: 'affected' },
      { version: '0.9.0', range: null, status: 'unaffected' },
    ],
    analysisState: null,
    recommendationText: null,
  });
  assert.equal(nullInstalledPreBug.applicabilityStatus, 'UNKNOWN');
  assert.equal(nullInstalledPreBug.fixedVersion, null);
  assert.equal(nullInstalledPreBug.fixProvenance, 'NONE');

  // Wave 4.3C: installedVersion === null with vers affected range + post-range exact unaffected version IS valid
  const nullInstalledPostRangeFix = evaluateCycloneDxPackageFinding({
    ecosystem: 'npm',
    installedVersion: null,
    versions: [
      { version: null, range: 'vers:npm/>=1.0.0|<2.0.0', status: 'affected' },
      { version: '2.0.0', range: null, status: 'unaffected' },
    ],
    analysisState: null,
    recommendationText: null,
  });
  assert.equal(nullInstalledPostRangeFix.applicabilityStatus, 'UNKNOWN');
  assert.equal(nullInstalledPostRangeFix.fixedVersion, '2.0.0');
  assert.equal(nullInstalledPostRangeFix.fixProvenance, 'VERIFIED_ADVISORY_FIELD');

  // Wave 4.3C: non-semver installed version in npm or candidate inside affected range must NEVER claim verified fix
  const nonSemverInstalled = evaluateCycloneDxPackageFinding({
    ecosystem: 'npm',
    installedVersion: 'custom-tag',
    versions: [
      { version: '1.0.0', range: null, status: 'affected' },
      { version: '2.0.0', range: null, status: 'unaffected' },
    ],
    analysisState: null,
    recommendationText: null,
  });
  assert.equal(nonSemverInstalled.applicabilityStatus, 'UNKNOWN');
  assert.equal(nonSemverInstalled.fixedVersion, null);

  const candidateInsideAffectedRange = evaluateCycloneDxPackageFinding({
    ecosystem: 'npm',
    installedVersion: '1.4.0',
    versions: [
      { version: null, range: 'vers:npm/>=1.0.0|<2.0.0', status: 'affected' },
      { version: '1.8.0', range: null, status: 'unaffected' },
    ],
    analysisState: null,
    recommendationText: null,
  });
  assert.equal(candidateInsideAffectedRange.applicabilityStatus, 'AFFECTED');
  assert.equal(candidateInsideAffectedRange.fixedVersion, null);
  assert.equal(candidateInsideAffectedRange.fixProvenance, 'NONE');
});
