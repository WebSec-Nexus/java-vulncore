// Role: Gradle Build Script & Lockfile Manifest Parser
// Flow: build.gradle / build.gradle.kts / gradle.lockfile -> regex DSL parser -> Dependency record array
// Boundary: Pure JavaScript ESM, zero external dependencies

export class GradleParser {
  static parse(content, filename = 'build.gradle') {
    if (filename.endsWith('.lockfile')) {
      return GradleParser.parseLockfile(content, filename);
    }
    return GradleParser.parseBuildGradle(content, filename);
  }

  static parseLockfile(content, filename) {
    const dependencies = [];
    const lines = content.split(/\r?\n/);

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;

      // format: groupId:artifactId:version=classpaths
      const match = trimmed.match(/^([^:]+):([^:]+):([^=]+)=/);
      if (match) {
        dependencies.push({
          manifest: filename,
          manifestType: 'gradle-lockfile',
          groupId: match[1].trim(),
          artifactId: match[2].trim(),
          version: match[3].trim(),
          rawVersion: match[3].trim(),
          scope: 'locked'
        });
      }
    }

    return {
      manifest: filename,
      dependencies
    };
  }

  static parseBuildGradle(content, filename) {
    const dependencies = [];
    const properties = new Map();

    // 1. Extract ext, val, def, or extra properties
    const extRegex = /(?:ext\.|val\s+|def\s+|extra\[['"])?([a-zA-Z0-9_.-]+)(?:['"]\])?\s*=\s*['"]([^'"]+)['"]/g;
    let em;
    while ((em = extRegex.exec(content)) !== null) {
      properties.set(em[1].trim(), em[2].trim());
    }

    // 2. Extract standard string coordinates: e.g. implementation 'org.springframework:spring-beans:5.3.10'
    // or Kotlin DSL: implementation("org.springframework:spring-beans:5.3.10")
    const coordRegex = /(?:implementation|api|compile|runtimeOnly|testImplementation)\s*\(?\s*['"]([^:'"\s]+):([^:'"\s]+):([^:'"\s\)]+)['"]\s*\)?/g;
    let cm;
    while ((cm = coordRegex.exec(content)) !== null) {
      const rawVersion = cm[3].trim();
      let resolvedVersion = rawVersion;

      // Handle $springVersion, ${springVersion}, and composite templates
      resolvedVersion = resolvedVersion.replace(/\$\{?([a-zA-Z0-9_.-]+)\}?/g, (match, varName) => {
        return properties.has(varName) ? properties.get(varName) : match;
      });

      dependencies.push({
        manifest: filename,
        manifestType: 'gradle',
        groupId: cm[1].trim(),
        artifactId: cm[2].trim(),
        version: resolvedVersion,
        rawVersion,
        scope: 'implementation'
      });
    }

    // 3. Extract map-style coordinates: implementation group: '...', name: '...', version: '...'
    const mapRegex = /(?:implementation|api|compile)\s+group:\s*['"]([^'"]+)['"],\s*name:\s*['"]([^'"]+)['"],\s*version:\s*['"]([^'"]+)['"]/g;
    let mm;
    while ((mm = mapRegex.exec(content)) !== null) {
      dependencies.push({
        manifest: filename,
        manifestType: 'gradle',
        groupId: mm[1].trim(),
        artifactId: mm[2].trim(),
        version: mm[3].trim(),
        rawVersion: mm[3].trim(),
        scope: 'implementation'
      });
    }

    return {
      manifest: filename,
      properties: Object.fromEntries(properties),
      dependencies
    };
  }
}
