// Role: Maven POM XML Manifest Parser & Property Interpolator
// Flow: pom.xml text -> XML tag extraction -> properties interpolation (${var}) -> Dependency record array
// Boundary: Pure JavaScript ESM, zero external dependencies

export class PomParser {
  static resolveValue(inputStr, propertiesMap) {
    if (!inputStr || typeof inputStr !== 'string') return inputStr;
    let res = inputStr;
    let depth = 0;
    while (res.includes('${') && depth++ < 10) {
      const prev = res;
      res = res.replace(/\$\{([^}]+)\}/g, (match, propName) => {
        return propertiesMap.has(propName) ? propertiesMap.get(propName) : match;
      });
      if (res === prev) break;
    }
    return res;
  }

  static parse(pomXmlContent, filename = 'pom.xml') {
    const properties = new Map();
    const dependencies = [];

    // 1. Extract parent version if present: <parent><version>...</version></parent>
    const parentMatch = pomXmlContent.match(/<parent>([\s\S]*?)<\/parent>/i);
    if (parentMatch) {
      const parentVersionMatch = parentMatch[1].match(/<version>([^<]+)<\/version>/i);
      const parentGroupMatch = parentMatch[1].match(/<groupId>([^<]+)<\/groupId>/i);
      if (parentVersionMatch) {
        const pv = parentVersionMatch[1].trim();
        properties.set('project.parent.version', pv);
        properties.set('parent.version', pv);
      }
      if (parentGroupMatch) {
        const pg = parentGroupMatch[1].trim();
        properties.set('project.parent.groupId', pg);
      }
    }

    // 2. Extract top-level project coordinates (strip parent and dependencies)
    const strippedContent = pomXmlContent
      .replace(/<parent>[\s\S]*?<\/parent>/gi, '')
      .replace(/<dependencies>[\s\S]*?<\/dependencies>/gi, '');
    const topVersionMatch = strippedContent.match(/<version>([^<]+)<\/version>/i);
    const topGroupMatch = strippedContent.match(/<groupId>([^<]+)<\/groupId>/i);
    if (topVersionMatch) {
      const tv = topVersionMatch[1].trim();
      properties.set('project.version', tv);
      properties.set('version', tv);
    } else if (properties.has('parent.version')) {
      properties.set('project.version', properties.get('parent.version'));
      properties.set('version', properties.get('parent.version'));
    }
    if (topGroupMatch) {
      const tg = topGroupMatch[1].trim();
      properties.set('project.groupId', tg);
    }

    // 3. Extract <properties>...</properties>
    const propsBlockMatch = pomXmlContent.match(/<properties>([\s\S]*?)<\/properties>/i);
    if (propsBlockMatch) {
      const propsContent = propsBlockMatch[1];
      const propRegex = /<([a-zA-Z0-9_.-]+)>([^<]+)<\/\1>/g;
      let m;
      while ((m = propRegex.exec(propsContent)) !== null) {
        properties.set(m[1].trim(), m[2].trim());
      }
    }

    // 4. Multi-pass property self-resolution (up to 5 passes for nested properties)
    for (let pass = 0; pass < 5; pass++) {
      let changed = false;
      for (const [key, val] of properties.entries()) {
        if (typeof val === 'string' && val.includes('${')) {
          const resolved = PomParser.resolveValue(val, properties);
          if (resolved !== val) {
            properties.set(key, resolved);
            changed = true;
          }
        }
      }
      if (!changed) break;
    }

    // 5. Extract <dependency>...</dependency> blocks
    const depRegex = /<dependency>([\s\S]*?)<\/dependency>/gi;
    let depMatch;
    while ((depMatch = depRegex.exec(pomXmlContent)) !== null) {
      const block = depMatch[1];
      const gMatch = block.match(/<groupId>([^<]+)<\/groupId>/i);
      const aMatch = block.match(/<artifactId>([^<]+)<\/artifactId>/i);
      const vMatch = block.match(/<version>([^<]+)<\/version>/i);
      const sMatch = block.match(/<scope>([^<]+)<\/scope>/i);

      if (gMatch && aMatch) {
        const rawGroupId = gMatch[1].trim();
        const rawArtifactId = aMatch[1].trim();
        const rawVersion = vMatch ? vMatch[1].trim() : '';

        const groupId = PomParser.resolveValue(rawGroupId, properties);
        const artifactId = PomParser.resolveValue(rawArtifactId, properties);
        const resolvedVersion = PomParser.resolveValue(rawVersion, properties);

        dependencies.push({
          manifest: filename,
          manifestType: 'maven',
          groupId,
          artifactId,
          version: resolvedVersion,
          rawVersion,
          scope: sMatch ? sMatch[1].trim() : 'compile'
        });
      }
    }

    return {
      manifest: filename,
      properties: Object.fromEntries(properties),
      dependencies
    };
  }
}
