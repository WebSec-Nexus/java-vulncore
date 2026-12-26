// Role: Cryptographic VEX Attestation Engine (CycloneDX v1.5, SPDX v3.0, in-toto v1.0 DSSE)
// Flow: Map findings -> generate CycloneDX / SPDX VEX -> encapsulate in in-toto Statement & DSSE Envelope -> sign & verify with Ed25519/ECDSA
// Boundary: Pure JavaScript ESM, zero external dependencies (Node.js node:crypto, node:fs, node:path)

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Standard CycloneDX v1.5 VEX justification options
 */
export const CYCLONEDX_JUSTIFICATIONS = {
  CODE_NOT_PRESENT: 'code_not_present',
  CODE_NOT_REACHABLE: 'code_not_reachable',
  REQUIRES_CONFIGURATION: 'requires_configuration',
  REQUIRES_DEPENDENCY: 'requires_dependency',
  REQUIRES_ENVIRONMENT: 'requires_environment',
  PROTECTED_BY_COMPILER: 'protected_by_compiler',
  PROTECTED_AT_RUNTIME: 'protected_at_runtime',
  PROTECTED_AT_PERIMETER: 'protected_at_perimeter',
  PROTECTED_BY_MITIGATING_CONTROL: 'protected_by_mitigating_control'
};

/**
 * Standard SPDX v3.0 VEX justification options
 */
export const SPDX_JUSTIFICATIONS = {
  COMPONENT_NOT_PRESENT: 'componentNotPresent',
  INLINE_CODE_NOT_PRESENT: 'inlineCodeNotPresent',
  CODE_NOT_REACHABLE: 'codeNotReachable',
  VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY: 'vulnerableCodeCannotBeControlledByAdversary',
  INLINE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY: 'inlineCodeCannotBeControlledByAdversary',
  CODE_NOT_PRESENT: 'codeNotPresent'
};

/**
 * Generates a standard CycloneDX v1.5 VEX document from findings.
 * @param {Array<Object>} findings - SAST / SCA security findings
 * @param {Object} options - Configuration options
 * @returns {Object} CycloneDX v1.5 BOM object with VEX vulnerabilities and components
 */
export function generateCycloneDxVex(findings = [], options = {}) {
  const timestamp = options.timestamp || new Date().toISOString();
  const componentName = options.componentName || 'java-application';
  const componentVersion = options.componentVersion || '1.0.0';
  const rootComponentRef = `pkg:generic/${componentName}@${componentVersion}`;

  const rootComponent = {
    'bom-ref': rootComponentRef,
    type: 'application',
    name: componentName,
    version: componentVersion,
    description: options.componentDescription || 'Target Java/Kotlin application'
  };

  const componentsMap = new Map();
  componentsMap.set(rootComponentRef, rootComponent);

  const vulnerabilities = [];

  for (let idx = 0; idx < findings.length; idx++) {
    const f = findings[idx];
    const vulnId = f.cveId || f.cve || f.ruleId || `VULN-${idx + 1}`;
    const bomRef = `vuln-ref-${vulnId}-${idx + 1}`;

    let targetComponentRef = rootComponentRef;
    if (f.package || f.dependency) {
      const pkgName = f.package || f.dependency;
      const pkgVer = f.version || f.installedVersion || 'unknown';
      targetComponentRef = `pkg:maven/${pkgName}@${pkgVer}`;

      if (!componentsMap.has(targetComponentRef)) {
        componentsMap.set(targetComponentRef, {
          'bom-ref': targetComponentRef,
          type: 'library',
          name: pkgName,
          version: pkgVer,
          purl: targetComponentRef
        });
      }
    }

    const severity = (f.severity || 'MEDIUM').toLowerCase();
    const score = typeof f.cvssScore === 'number'
      ? f.cvssScore
      : (severity === 'critical' ? 9.8 : severity === 'high' ? 8.2 : severity === 'medium' ? 5.5 : 2.5);

    const state = f.vexState || options.state || 'affected';
    const justification = f.vexJustification || options.justification || (state === 'not_affected' ? CYCLONEDX_JUSTIFICATIONS.CODE_NOT_REACHABLE : undefined);
    const detail = f.vexDetail || options.detail || f.remediation || f.description || 'Assessed by java-vulncore';

    const vulnEntry = {
      'bom-ref': bomRef,
      id: vulnId,
      source: {
        name: f.cveId || f.cve ? 'NVD' : 'java-vulncore',
        url: f.cveId || f.cve ? `https://nvd.nist.gov/vuln/detail/${f.cveId || f.cve}` : 'https://github.com/WebSec-Nexus/java-vulncore'
      },
      ratings: [
        {
          source: { name: 'java-vulncore' },
          score,
          severity,
          method: 'CVSSv31',
          vector: f.cvssVector || `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:${severity === 'critical' ? 'H' : 'L'}/I:${severity === 'critical' ? 'H' : 'L'}/A:${severity === 'critical' ? 'H' : 'L'}`
        }
      ],
      description: f.description || f.message || `Finding ${f.ruleId}`,
      detail: f.snippet ? `Vulnerable code at ${f.file}:${f.line}\nSnippet: ${f.snippet}` : undefined,
      analysis: {
        state,
        justification,
        detail,
        response: f.vexResponse || (state === 'fixed' ? ['update'] : ['workaround_available'])
      },
      affects: [
        {
          ref: targetComponentRef
        }
      ]
    };

    vulnerabilities.push(vulnEntry);
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: options.version || 1,
    metadata: {
      timestamp,
      tools: [
        {
          vendor: 'java-vulncore',
          name: 'java-vulncore',
          version: '2.3.0'
        }
      ],
      component: rootComponent
    },
    components: Array.from(componentsMap.values()),
    vulnerabilities
  };
}

/**
 * Generates an SPDX v3.0 JSON-LD VEX document from findings.
 * @param {Array<Object>} findings - SAST / SCA security findings
 * @param {Object} options - Configuration options
 * @returns {Object} SPDX v3.0 JSON-LD document
 */
export function generateSpdxVex(findings = [], options = {}) {
  const timestamp = options.timestamp || new Date().toISOString();
  const componentName = options.componentName || 'java-application';
  const componentVersion = options.componentVersion || '1.0.0';
  const docId = `urn:spdx.dev:document-${crypto.randomUUID()}`;
  const rootPackageId = `urn:spdx.dev:package-${componentName}-${componentVersion}`;

  const graph = [];

  // SpdxDocument
  graph.push({
    type: 'SpdxDocument',
    spdxId: docId,
    name: options.documentName || `${componentName}-vex-attestation`,
    creationInfo: {
      specVersion: '3.0.1',
      created: timestamp,
      createdBy: ['urn:spdx.dev:agent-tool-java-vulncore-2.3.0']
    },
    rootElement: [rootPackageId]
  });

  // Root Software Package
  graph.push({
    type: 'software_Package',
    spdxId: rootPackageId,
    name: componentName,
    packageVersion: componentVersion,
    description: options.componentDescription || 'Target Java/Kotlin application assessed by java-vulncore'
  });

  for (let idx = 0; idx < findings.length; idx++) {
    const f = findings[idx];
    const vulnId = f.cveId || f.cve || f.ruleId || `VULN-${idx + 1}`;
    const vulnSpdxId = `urn:spdx.dev:vuln-${vulnId.toLowerCase()}-${idx + 1}`;
    const relSpdxId = `urn:spdx.dev:relationship-${crypto.randomUUID()}`;

    // Target package reference
    let targetPackageId = rootPackageId;
    if (f.package || f.dependency) {
      const pkgName = f.package || f.dependency;
      const pkgVer = f.version || f.installedVersion || 'unknown';
      targetPackageId = `urn:spdx.dev:package-${pkgName}-${pkgVer}`;

      if (!graph.some(el => el.spdxId === targetPackageId)) {
        graph.push({
          type: 'software_Package',
          spdxId: targetPackageId,
          name: pkgName,
          packageVersion: pkgVer
        });
      }
    }

    // Vulnerability node
    graph.push({
      type: 'security_Vulnerability',
      spdxId: vulnSpdxId,
      name: vulnId,
      summary: f.description || f.message || `Vulnerability ${vulnId}`,
      externalIdentifier: [
        {
          externalIdentifierType: f.cveId || f.cve ? 'cve' : 'securityOther',
          identifier: vulnId
        }
      ]
    });

    // VEX Assessment Relationship
    const state = f.vexState || options.state || 'affected';
    let relType = 'security_VexAffectedVulnAssessmentRelationship';
    let relationshipType = 'affects';
    let justification = undefined;

    if (state === 'not_affected') {
      relType = 'security_VexNotAffectedVulnAssessmentRelationship';
      relationshipType = 'doesNotAffect';
      justification = f.vexJustification || options.justification || SPDX_JUSTIFICATIONS.CODE_NOT_REACHABLE;
    } else if (state === 'fixed') {
      relType = 'security_VexFixedVulnAssessmentRelationship';
      relationshipType = 'fixedIn';
    }

    const relNode = {
      type: relType,
      spdxId: relSpdxId,
      from: vulnSpdxId,
      to: [targetPackageId],
      relationshipType,
      vexVersion: '1.0',
      status: state,
      impactStatement: f.vexDetail || options.detail || f.remediation || f.description || 'Assessed by java-vulncore'
    };

    if (justification) {
      relNode.justification = justification;
    }

    if (state === 'affected' && (f.remediation || options.actionStatement)) {
      relNode.actionStatement = f.remediation || options.actionStatement;
    }

    graph.push(relNode);
  }

  return {
    '@context': 'https://spdx.org/rdf/3.0.1/spdx-context.jsonld',
    '@graph': graph
  };
}

/**
 * Computes DSSE Pre-Authentication Encoding (PAE) according to Dead Simple Signing Envelope spec.
 * PAE(type, body) = "DSSEv1 " + len(type) + " " + type + " " + len(body) + " " + body
 * @param {string} payloadType
 * @param {Buffer} payloadBuffer
 * @returns {Buffer}
 */
export function computePae(payloadType, payloadBuffer) {
  const encType = Buffer.from(payloadType, 'utf8');
  const prefix = Buffer.from(`DSSEv1 ${encType.length} `);
  const sep = Buffer.from(` ${payloadBuffer.length} `);
  return Buffer.concat([prefix, encType, sep, payloadBuffer]);
}

/**
 * Builds an in-toto Attestation Specification v1.0 Statement encapsulated in a DSSE envelope.
 * @param {Object|Array<Object>} subject - Subject artifact ({ name, sha256 } or array of subjects)
 * @param {string} predicateType - Predicate URI
 * @param {Object} predicate - Predicate payload (e.g., CycloneDX or SPDX VEX)
 * @returns {Object} Unsigned DSSE Envelope with in-toto Statement
 */
export function buildInTotoEnvelope(subject, predicateType, predicate) {
  const subjects = Array.isArray(subject) ? subject : [subject];
  const formattedSubjects = subjects.map(s => {
    if (typeof s === 'string') {
      return {
        name: path.basename(s),
        digest: {
          sha256: fs.existsSync(s) ? crypto.createHash('sha256').update(fs.readFileSync(s)).digest('hex') : ''
        }
      };
    }
    return {
      name: s.name || 'target-artifact',
      digest: {
        sha256: s.sha256 || s.digest?.sha256 || ''
      }
    };
  });

  const statement = {
    _type: 'https://in-toto.io/Statement/v1',
    subject: formattedSubjects,
    predicateType: predicateType || 'https://cyclonedx.org/bom',
    predicate
  };

  const payloadBuffer = Buffer.from(JSON.stringify(statement), 'utf8');

  return {
    payloadType: 'application/vnd.in-toto+json',
    payload: payloadBuffer.toString('base64'),
    signatures: []
  };
}

/**
 * Cryptographically signs a DSSE envelope using Node.js native crypto (Ed25519 or ECDSA P-256).
 * @param {Object} envelope - DSSE Envelope
 * @param {string|crypto.KeyObject} privateKey - Private key in PEM string or KeyObject
 * @param {string} [keyId='key-1'] - Key ID identifier
 * @returns {Object} Signed DSSE Envelope
 */
export function signEnvelope(envelope, privateKey, keyId = 'key-1') {
  if (!envelope || !envelope.payload || !envelope.payloadType) {
    throw new Error('Invalid DSSE envelope: payload and payloadType are required');
  }

  const payloadBuffer = Buffer.from(envelope.payload, 'base64');
  const pae = computePae(envelope.payloadType, payloadBuffer);

  let keyObj;
  if (typeof privateKey === 'string') {
    keyObj = crypto.createPrivateKey(privateKey);
  } else {
    keyObj = privateKey;
  }

  const keyType = keyObj.asymmetricKeyType?.toLowerCase();
  let sigBuffer;

  if (keyType === 'ed25519') {
    sigBuffer = crypto.sign(null, pae, keyObj);
  } else {
    // ECDSA (e.g. prime256v1 / P-256) or RSA
    sigBuffer = crypto.sign('SHA256', pae, keyObj);
  }

  envelope.signatures = envelope.signatures || [];
  envelope.signatures.push({
    keyid: keyId,
    sig: sigBuffer.toString('base64')
  });

  return envelope;
}

/**
 * Verifies signatures on a DSSE envelope using Node.js native crypto.
 * @param {Object} envelope - DSSE Envelope
 * @param {string|crypto.KeyObject} publicKey - Public key in PEM string or KeyObject
 * @returns {Object} Verification result { valid: boolean, signaturesChecked: number, verifiedKeyIds: string[] }
 */
export function verifyEnvelope(envelope, publicKey) {
  if (!envelope || !envelope.payload || !envelope.payloadType || !Array.isArray(envelope.signatures)) {
    return { valid: false, signaturesChecked: 0, verifiedKeyIds: [], error: 'Malformed envelope structure' };
  }

  if (envelope.signatures.length === 0) {
    return { valid: false, signaturesChecked: 0, verifiedKeyIds: [], error: 'Envelope contains zero signatures' };
  }

  const payloadBuffer = Buffer.from(envelope.payload, 'base64');
  const pae = computePae(envelope.payloadType, payloadBuffer);

  let pubKeyObj;
  try {
    if (typeof publicKey === 'string') {
      pubKeyObj = crypto.createPublicKey(publicKey);
    } else {
      pubKeyObj = publicKey;
    }
  } catch (err) {
    return { valid: false, signaturesChecked: 0, verifiedKeyIds: [], error: `Invalid public key: ${err.message}` };
  }

  const keyType = pubKeyObj.asymmetricKeyType?.toLowerCase();
  const verifiedKeyIds = [];

  for (const sigEntry of envelope.signatures) {
    try {
      const sigBuf = Buffer.from(sigEntry.sig, 'base64');
      let isValid = false;

      if (keyType === 'ed25519') {
        isValid = crypto.verify(null, pae, pubKeyObj, sigBuf);
      } else {
        isValid = crypto.verify('SHA256', pae, pubKeyObj, sigBuf);
      }

      if (isValid) {
        verifiedKeyIds.push(sigEntry.keyid || 'unknown');
      }
    } catch {
      // Signature mismatch or algorithm mismatch for this key
    }
  }

  return {
    valid: verifiedKeyIds.length > 0,
    signaturesChecked: envelope.signatures.length,
    verifiedKeyIds
  };
}

/**
 * Programmatic VEX Attestation Suite for CycloneDX, SPDX and in-toto DSSE.
 */
export class VexAttestation {
  /**
   * Generates a cryptographic keypair (Ed25519 or ECDSA P-256) using node:crypto.
   * @param {'ed25519'|'ec'|'rsa'} [type='ed25519']
   * @returns {{ publicKey: string, privateKey: string, type: string, keyId: string }}
   */
  static generateKeyPair(type = 'ed25519') {
    const keyId = `key-${crypto.randomBytes(6).toString('hex')}`;

    if (type === 'ec') {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
      });
      return { publicKey, privateKey, type: 'ec-p256', keyId };
    }

    if (type === 'rsa') {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
      });
      return { publicKey, privateKey, type: 'rsa-2048', keyId };
    }

    // Default: Ed25519
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    return { publicKey, privateKey, type: 'ed25519', keyId };
  }

  static generateCycloneDxVex = generateCycloneDxVex;
  static generateSpdxVex = generateSpdxVex;
  static buildInTotoEnvelope = buildInTotoEnvelope;
  static signEnvelope = signEnvelope;
  static verifyEnvelope = verifyEnvelope;

  /**
   * Exports findings as CycloneDX v1.5 or SPDX v3.0 VEX JSON.
   * @param {Array<Object>} findings
   * @param {Object} options
   * @returns {string} Formatted JSON
   */
  exportVex(findings, options = {}) {
    const format = (options.format || 'cyclonedx').toLowerCase();
    let doc;
    if (format === 'spdx' || format === 'spdx3' || format === 'jsonld') {
      doc = generateSpdxVex(findings, options);
    } else {
      doc = generateCycloneDxVex(findings, options);
    }
    return JSON.stringify(doc, null, 2);
  }

  /**
   * Creates and optionally signs an in-toto VEX attestation envelope.
   * @param {Array<Object>} findings
   * @param {Object} options
   * @returns {Object} DSSE Envelope
   */
  createAttestation(findings, options = {}) {
    const format = (options.format || 'cyclonedx').toLowerCase();
    const predicate = format === 'spdx' ? generateSpdxVex(findings, options) : generateCycloneDxVex(findings, options);
    const predicateType = format === 'spdx' ? 'https://spdx.dev/Document/v3.0' : 'https://cyclonedx.org/bom';

    const envelope = buildInTotoEnvelope(
      options.subject || { name: options.componentName || 'java-app', sha256: '0000000000000000000000000000000000000000000000000000000000000000' },
      predicateType,
      predicate
    );

    if (options.privateKey) {
      signEnvelope(envelope, options.privateKey, options.keyId || 'key-1');
    }

    return envelope;
  }

  sign(envelope, privateKey, keyId = 'key-1') {
    return signEnvelope(envelope, privateKey, keyId);
  }

  verify(envelope, publicKey) {
    return verifyEnvelope(envelope, publicKey);
  }
}
