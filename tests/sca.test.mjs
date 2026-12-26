import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { MavenVersion } from '../src/sca/maven_version.mjs';
import { ScaEngine } from '../src/sca/sca_engine.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SCA_FIXTURES_DIR = path.join(__dirname, 'fixtures', 'sca');

test('MavenVersion accurately compares versions and qualifiers', () => {
  assert.equal(MavenVersion.compare('1.0', '2.0'), -1);
  assert.equal(MavenVersion.compare('2.0.0', '2.0'), 0);
  assert.equal(MavenVersion.compare('2.15.0', '2.14.1'), 1);
  assert.equal(MavenVersion.compare('1.0-alpha', '1.0-beta'), -1);
  assert.equal(MavenVersion.compare('1.0-beta', '1.0-rc'), -1);
  assert.equal(MavenVersion.compare('1.0-rc', '1.0'), -1);
  assert.equal(MavenVersion.compare('1.0', '1.0.RELEASE'), 0);
  assert.equal(MavenVersion.compare('1.0.RELEASE', '1.0.Final'), 0);
});

test('MavenVersion evaluates version ranges', () => {
  assert.equal(MavenVersion.satisfies('2.14.1', '[2.0-beta9, 2.15.0)'), true);
  assert.equal(MavenVersion.satisfies('2.15.0', '[2.0-beta9, 2.15.0)'), false);
  assert.equal(MavenVersion.satisfies('1.2.80', '[, 1.2.83)'), true);
  assert.equal(MavenVersion.satisfies('1.2.83', '[, 1.2.83)'), false);
  assert.equal(MavenVersion.satisfies('5.3.10', '[5.3.0, 5.3.18)'), true);
  assert.equal(MavenVersion.satisfies('5.3.18', '[5.3.0, 5.3.18)'), false);
});

test('ScaEngine audits pom.xml with property interpolation', () => {
  const engine = new ScaEngine();
  const pomPath = path.join(SCA_FIXTURES_DIR, 'pom.xml');
  const findings = engine.scanManifestFile(pomPath);

  assert(findings.length >= 2, `Expected at least 2 findings in pom.xml, found ${findings.length}`);
  const log4j = findings.find(f => f.ruleId === 'CVE-2021-44228');
  assert(log4j, 'Log4Shell CVE-2021-44228 must be detected');
  assert.equal(log4j.component, 'org.apache.logging.log4j:log4j-core');
  assert.equal(log4j.version, '2.14.1');
  assert.equal(log4j.severity, 'CRITICAL');

  const fastjson = findings.find(f => f.ruleId === 'CVE-2022-25845');
  assert(fastjson, 'Fastjson CVE-2022-25845 must be detected');
});

test('ScaEngine audits build.gradle and gradle.lockfile', () => {
  const engine = new ScaEngine();

  // Test build.gradle
  const gradlePath = path.join(SCA_FIXTURES_DIR, 'build.gradle');
  const gradleFindings = engine.scanManifestFile(gradlePath);
  assert(gradleFindings.length >= 2);
  assert(gradleFindings.some(f => f.ruleId === 'CVE-2022-22965')); // Spring4Shell
  assert(gradleFindings.some(f => f.ruleId === 'CVE-2015-7501'));  // Commons Collections

  // Test gradle.lockfile
  const lockfilePath = path.join(SCA_FIXTURES_DIR, 'gradle.lockfile');
  const lockFindings = engine.scanManifestFile(lockfilePath);
  assert(lockFindings.length >= 1);
  assert(lockFindings.some(f => f.ruleId === 'CVE-2019-12384')); // Jackson-databind
});

test('MavenVersion handles numbered qualifiers (rc1, rc2, beta1)', () => {
  assert.equal(MavenVersion.compare('1.0.0-rc1', '1.0.0-rc2'), -1);
  assert.equal(MavenVersion.compare('1.0.0-rc2', '1.0.0-rc1'), 1);
  assert.equal(MavenVersion.compare('1.0.0-beta1', '1.0.0-rc1'), -1);
  assert.equal(MavenVersion.compare('1.0.0-rc1', '1.0.0'), -1);
  assert.equal(MavenVersion.satisfies('1.0.0-rc1', '[1.0.0-beta1, 1.0.0)'), true);
});

test('PomParser resolves multi-level nested properties and composite placeholders', async () => {
  const { PomParser } = await import('../src/sca/pom_parser.mjs');
  const pomXml = `
    <project>
      <groupId>com.example</groupId>
      <artifactId>my-app</artifactId>
      <version>3.0.0</version>
      <properties>
        <core.version>2.14.1</core.version>
        <app.version>\${core.version}</app.version>
        <pkg.prefix>org.apache.logging.log4j</pkg.prefix>
      </properties>
      <dependencies>
        <dependency>
          <groupId>\${pkg.prefix}</groupId>
          <artifactId>log4j-core</artifactId>
          <version>\${app.version}</version>
        </dependency>
        <dependency>
          <groupId>com.example</groupId>
          <artifactId>my-lib</artifactId>
          <version>\${project.version}-RELEASE</version>
        </dependency>
      </dependencies>
    </project>
  `;

  const parsed = PomParser.parse(pomXml, 'custom-pom.xml');
  assert.equal(parsed.dependencies.length, 2);
  assert.equal(parsed.dependencies[0].groupId, 'org.apache.logging.log4j');
  assert.equal(parsed.dependencies[0].version, '2.14.1');
  assert.equal(parsed.dependencies[1].version, '3.0.0-RELEASE');
});

test('GradleParser resolves Kotlin DSL val and string templates', async () => {
  const { GradleParser } = await import('../src/sca/gradle_parser.mjs');
  const buildGradle = `
    val springVersion = "5.3.18"
    val log4jVersion = "2.14.1"

    dependencies {
        implementation("org.springframework:spring-core:$springVersion")
        implementation("org.apache.logging.log4j:log4j-core:\${log4jVersion}")
    }
  `;

  const parsed = GradleParser.parse(buildGradle, 'build.gradle.kts');
  assert.equal(parsed.dependencies.length, 2);
  assert.equal(parsed.dependencies[0].version, '5.3.18');
  assert.equal(parsed.dependencies[1].version, '2.14.1');
});
