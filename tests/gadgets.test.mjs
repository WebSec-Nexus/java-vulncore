import test from 'node:test';
import assert from 'node:assert/strict';
import { JavaParser } from '../src/core/java_ast_parser.mjs';
import { GadgetChainAnalyzer } from '../src/core/gadget_chain_analyzer.mjs';
import { DeserializationRule } from '../src/rules/deserialization.mjs';

test('GadgetChainAnalyzer detects dangerous custom readObject() gadgets', () => {
  const code = `
    package com.example.gadget;

    import java.io.Serializable;
    import java.io.ObjectInputStream;
    import java.lang.reflect.Method;

    public class CustomGadgetPayload implements Serializable {
        private String targetMethod;

        private void readObject(ObjectInputStream in) throws Exception {
            in.defaultReadObject();
            Method m = this.getClass().getMethod(targetMethod);
            m.invoke(this);
        }
    }
  `;

  const ast = JavaParser.parse(code, 'CustomGadgetPayload.java');
  const analyzer = new GadgetChainAnalyzer();
  const findings = analyzer.analyzeCustomGadgets(ast);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'CRITICAL');
  assert.equal(findings[0].title, 'Custom Insecure Deserialization Gadget in readObject()');
  assert(findings[0].message.includes('CustomGadgetPayload'));
});

test('GadgetChainAnalyzer matches known gadget imports and correlates dependencies', () => {
  const code = `
    package com.example.app;

    import org.apache.commons.beanutils.BeanComparator;
    import com.sun.syndication.feed.impl.ToStringBean;
    import org.codehaus.groovy.runtime.ConvertedClosure;
    import java.io.InputStream;
    import java.io.ObjectInputStream;

    public class DeserializerConsumer {
        public Object doRead(InputStream is) throws Exception {
            ObjectInputStream ois = new ObjectInputStream(is);
            return ois.readObject();
        }
    }
  `;

  const ast = JavaParser.parse(code, 'DeserializerConsumer.java');
  const analyzer = new GadgetChainAnalyzer();
  const matched = analyzer.matchKnownGadgetImports(ast);

  assert.equal(matched.length, 3);
  assert(matched.some(m => m.family === 'Commons-Beanutils' && m.cve === 'CVE-2019-10086'));
  assert(matched.some(m => m.family === 'ROME Tools' && m.cve === 'CVE-2015-5254'));
  assert(matched.some(m => m.family === 'Groovy' && m.cve === 'CVE-2015-3253'));

  const correlated = analyzer.correlateDependencies([
    { groupId: 'commons-collections', artifactId: 'commons-collections', version: '3.2.1' },
    { groupId: 'org.springframework', artifactId: 'spring-web', version: '5.3.18' }
  ]);
  assert.equal(correlated.length, 1);
  assert.equal(correlated[0].family, 'Commons-Collections');

  // Verify DeserializationRule enriches finding message with active gadgets
  const rule = new DeserializationRule();
  const findings = rule.check(ast, { dependencies: [{ artifactId: 'commons-collections' }] });
  assert(findings.length > 0);
  const readObjFinding = findings.find(f => f.snippet.includes('readObject'));
  assert(readObjFinding !== undefined);
  assert(readObjFinding.message.includes('Active Gadget Chains on Path'));
  assert(readObjFinding.message.includes('Commons-Beanutils'));
  assert(readObjFinding.message.includes('Commons-Collections'));
});
