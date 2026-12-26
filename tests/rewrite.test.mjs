import { test } from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { RecipeRunner } from '../src/rewrite/recipe_runner.mjs';
import { SECURITY_RECIPES } from '../src/rewrite/security_recipes.mjs';

test('RecipeRunner lists all 5 built-in OpenRewrite security recipes with metadata', () => {
  const runner = new RecipeRunner();
  const recipes = runner.listRecipes();

  assert.strictEqual(recipes.length, 5);
  const ids = recipes.map(r => r.id);
  assert.ok(ids.includes('jakarta-namespace-migration'));
  assert.ok(ids.includes('spring-security-6-modernization'));
  assert.ok(ids.includes('crypto-modernization'));
  assert.ok(ids.includes('log4j-parameterized-modernization'));
  assert.ok(ids.includes('secure-xml-factories'));

  for (const r of recipes) {
    assert.ok(r.name, `Recipe ${r.id} must have a name`);
    assert.ok(r.description, `Recipe ${r.id} must have a description`);
    assert.ok(Array.isArray(r.tags), `Recipe ${r.id} must have tags array`);
  }
});

test('Recipe jakarta-namespace-migration transforms javax.* to jakarta.*', () => {
  const runner = new RecipeRunner();
  const code = `
package com.example.web;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.persistence.Entity;
import javax.persistence.Id;
import javax.annotation.PostConstruct;

@Entity
public class UserEntity {
    @Id
    private Long id;

    @PostConstruct
    public void init() {}
}
`;
  const result = runner.runRecipe('jakarta-namespace-migration', code, 'UserEntity.java');

  assert.strictEqual(result.modified, true);
  assert.ok(result.changesCount >= 5);
  assert.ok(result.newSource.includes('import jakarta.servlet.http.HttpServletRequest;'));
  assert.ok(result.newSource.includes('import jakarta.servlet.http.HttpServletResponse;'));
  assert.ok(result.newSource.includes('import jakarta.persistence.Entity;'));
  assert.ok(result.newSource.includes('import jakarta.annotation.PostConstruct;'));
  assert.ok(!result.newSource.includes('javax.servlet'));
  assert.ok(!result.newSource.includes('javax.persistence'));
  assert.ok(result.diff.includes('--- a/UserEntity.java'));
  assert.ok(result.diff.includes('+import jakarta.servlet'));
});

test('Recipe spring-security-6-modernization upgrades deprecated Spring Security methods', () => {
  const runner = new RecipeRunner();
  const code = `
package com.example.security;

import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .authorizeRequests()
            .antMatchers("/api/public/**").permitAll()
            .anyRequest().authenticated()
            .and()
            .csrf().disable();
        return http.build();
    }
}
`;
  const result = runner.runRecipe('spring-security-6-modernization', code, 'SecurityConfig.java');

  assert.strictEqual(result.modified, true);
  assert.ok(result.newSource.includes('.authorizeHttpRequests()'));
  assert.ok(result.newSource.includes('.requestMatchers("/api/public/**")'));
  assert.ok(result.newSource.includes('.csrf(csrf -> csrf.disable())'));
  assert.ok(!result.newSource.includes('.authorizeRequests()'));
  assert.ok(!result.newSource.includes('.antMatchers('));
});

test('Recipe crypto-modernization upgrades weak MD5/DES and java.util.Random', () => {
  const runner = new RecipeRunner();
  const code = `
package com.example.crypto;

import java.security.MessageDigest;
import javax.crypto.Cipher;
import java.util.Random;

public class LegacyCryptoService {
    public void hashAndEncrypt(byte[] data) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
        Cipher cipher = Cipher.getInstance("DES");
        Random rng = new Random();
    }
}
`;
  const result = runner.runRecipe('crypto-modernization', code, 'LegacyCryptoService.java');

  assert.strictEqual(result.modified, true);
  assert.ok(result.newSource.includes('MessageDigest.getInstance("SHA-256")'));
  assert.ok(result.newSource.includes('Cipher.getInstance("AES/GCM/NoPadding")'));
  assert.ok(result.newSource.includes('import java.security.SecureRandom;'));
  assert.ok(result.newSource.includes('new SecureRandom()'));
  assert.ok(!result.newSource.includes('MessageDigest.getInstance("MD5")'));
  assert.ok(!result.newSource.includes('Cipher.getInstance("DES")'));
});

test('Recipe log4j-parameterized-modernization converts string concatenation to {} placeholders', () => {
  const runner = new RecipeRunner();
  const code = `
package com.example.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class LogService {
    private static final Logger log = LoggerFactory.getLogger(LogService.class);

    public void process(String username, int attempts) {
        log.info("User login attempt: " + username);
        log.warn("Invalid attempt number: " + attempts);
    }
}
`;
  const result = runner.runRecipe('log4j-parameterized-modernization', code, 'LogService.java');

  assert.strictEqual(result.modified, true);
  assert.ok(result.newSource.includes('log.info("User login attempt: {}", username)'));
  assert.ok(result.newSource.includes('log.warn("Invalid attempt number: {}", attempts)'));
});

test('Recipe secure-xml-factories injects OWASP XXE mitigations on DocumentBuilderFactory', () => {
  const runner = new RecipeRunner();
  const code = `
package com.example.xml;

import javax.xml.parsers.DocumentBuilderFactory;

public class XmlParserService {
    public void parseXml() throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        var builder = dbf.newDocumentBuilder();
    }
}
`;
  const result = runner.runRecipe('secure-xml-factories', code, 'XmlParserService.java');

  assert.strictEqual(result.modified, true);
  assert.ok(result.newSource.includes('dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'));
  assert.ok(result.newSource.includes('dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);'));
});

test('RecipeRunner runAllRecipes chains multiple recipes and consolidates unified diff', () => {
  const runner = new RecipeRunner();
  const code = `
package com.example.multi;

import javax.servlet.http.HttpServletRequest;
import java.security.MessageDigest;
import org.slf4j.Logger;

public class MultiModernization {
    public void execute(HttpServletRequest req, Logger log) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        log.info("Executing request: " + req);
    }
}
`;
  const result = runner.runAllRecipes(code, 'MultiModernization.java');

  assert.strictEqual(result.modified, true);
  assert.ok(result.appliedRecipes.length >= 3);
  assert.ok(result.newSource.includes('jakarta.servlet.http.HttpServletRequest'));
  assert.ok(result.newSource.includes('MessageDigest.getInstance("SHA-256")'));
  assert.ok(result.newSource.includes('log.info("Executing request: {}", req)'));
  assert.ok(result.diff.includes('--- a/MultiModernization.java'));
});

test('RecipeRunner runProject scans directory, respects dryRun, and exports patch file', () => {
  const runner = new RecipeRunner();
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rewrite-test-'));

  try {
    const javaFile = path.join(tempDir, 'App.java');
    const originalContent = 'import javax.servlet.Servlet;\npublic class App {}';
    fs.writeFileSync(javaFile, originalContent, 'utf8');

    const patchPath = path.join(tempDir, 'migration.patch');
    const outcome = runner.runProject(tempDir, {
      dryRun: true,
      outputPatchFile: patchPath
    });

    assert.strictEqual(outcome.dryRun, true);
    assert.strictEqual(outcome.filesScanned, 1);
    assert.strictEqual(outcome.filesModified, 1);
    assert.ok(outcome.totalChanges >= 1);
    assert.ok(fs.existsSync(patchPath), 'Patch file should be generated');

    const patchText = fs.readFileSync(patchPath, 'utf8');
    assert.ok(patchText.includes('+import jakarta.servlet.Servlet;'));

    // File on disk should remain unchanged in dryRun mode
    const diskContent = fs.readFileSync(javaFile, 'utf8');
    assert.strictEqual(diskContent, originalContent, 'Original file should not be modified in dryRun');

    // Now test applyInPlace
    const applyOutcome = runner.runProject(tempDir, {
      dryRun: false,
      applyInPlace: true
    });
    assert.strictEqual(applyOutcome.applyInPlace, true);
    const appliedContent = fs.readFileSync(javaFile, 'utf8');
    assert.ok(appliedContent.includes('import jakarta.servlet.Servlet;'), 'File should be modified in-place');
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});
