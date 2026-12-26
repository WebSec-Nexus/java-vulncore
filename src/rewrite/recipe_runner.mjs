// Role: OpenRewrite Autonomous Security Recipe Runner & Semantic Refactoring
// Flow: Discover recipes -> execute semantic AST transformations -> synthesize unified diff patches -> apply in-place or dry-run
// Boundary: Pure JavaScript ESM, zero external dependencies (Node.js node:fs, node:path)

import fs from 'node:fs';
import path from 'node:path';
import { SECURITY_RECIPES } from './security_recipes.mjs';

/**
 * OpenRewrite Autonomous Security Recipe Runner
 */
export class RecipeRunner {
  constructor(options = {}) {
    this.options = options;
    this.recipes = new Map();
    for (const r of SECURITY_RECIPES) {
      this.recipes.set(r.id, r);
    }
  }

  /**
   * Returns list of all available recipes
   */
  listRecipes() {
    return Array.from(this.recipes.values()).map(r => ({
      id: r.id,
      name: r.name,
      description: r.description,
      category: r.category,
      tags: r.tags
    }));
  }

  /**
   * Retrieves a recipe by ID
   */
  getRecipe(id) {
    return this.recipes.get(id) || null;
  }

  /**
   * Generates a standard unified diff between old and new content
   * @param {string} oldPath - Source file path
   * @param {string} newPath - Target file path
   * @param {string} oldText - Original content
   * @param {string} newText - Modified content
   * @returns {string} Unified diff text
   */
  generateUnifiedDiff(oldPath, newPath, oldText, newText) {
    if (oldText === newText) return '';

    const oldLines = oldText.split(/\r?\n/);
    const newLines = newText.split(/\r?\n/);

    const diffLines = [
      `--- a/${oldPath.replace(/\\/g, '/')}`,
      `+++ b/${newPath.replace(/\\/g, '/')}`
    ];

    // Find start and end of differences
    let startOld = 0;
    while (startOld < oldLines.length && startOld < newLines.length && oldLines[startOld] === newLines[startOld]) {
      startOld++;
    }

    let endOld = oldLines.length - 1;
    let endNew = newLines.length - 1;
    while (endOld >= startOld && endNew >= startOld && oldLines[endOld] === newLines[endNew]) {
      endOld--;
      endNew--;
    }

    const contextBefore = Math.max(0, startOld - 3);
    const contextAfterOld = Math.min(oldLines.length - 1, endOld + 3);
    const contextAfterNew = Math.min(newLines.length - 1, endNew + 3);

    const hunkOldCount = contextAfterOld - contextBefore + 1;
    const hunkNewCount = contextAfterNew - contextBefore + 1;

    diffLines.push(`@@ -${contextBefore + 1},${hunkOldCount} +${contextBefore + 1},${hunkNewCount} @@`);

    for (let i = contextBefore; i < startOld; i++) {
      diffLines.push(` ${oldLines[i]}`);
    }

    for (let i = startOld; i <= endOld; i++) {
      diffLines.push(`-${oldLines[i]}`);
    }

    for (let i = startOld; i <= endNew; i++) {
      diffLines.push(`+${newLines[i]}`);
    }

    for (let i = endOld + 1; i <= contextAfterOld; i++) {
      diffLines.push(` ${oldLines[i]}`);
    }

    return diffLines.join('\n') + '\n';
  }

  /**
   * Executes a single recipe on the provided source code
   * @param {string} recipeId - Recipe identifier
   * @param {string} sourceCode - Raw Java source code
   * @param {string} filename - Target file name
   * @returns {Object} Execution outcome
   */
  runRecipe(recipeId, sourceCode, filename = 'source.java') {
    const recipe = this.getRecipe(recipeId);
    if (!recipe) {
      throw new Error(`Unknown OpenRewrite recipe '${recipeId}'. Run listRecipes() to inspect available recipes.`);
    }

    const result = recipe.apply(sourceCode);
    const diff = result.modified
      ? this.generateUnifiedDiff(filename, filename, sourceCode, result.newSource)
      : '';

    return {
      recipeId: recipe.id,
      recipeName: recipe.name,
      modified: result.modified,
      changesCount: result.changesCount,
      description: result.description,
      newSource: result.newSource,
      diff
    };
  }

  /**
   * Runs all or a subset of recipes sequentially on source code
   */
  runAllRecipes(sourceCode, filename = 'source.java', options = {}) {
    const selectedIds = options.recipes && options.recipes !== 'all'
      ? (Array.isArray(options.recipes) ? options.recipes : [options.recipes])
      : Array.from(this.recipes.keys());

    let currentSource = sourceCode;
    let totalChanges = 0;
    const appliedRecipes = [];
    const diffs = [];

    for (const recipeId of selectedIds) {
      const outcome = this.runRecipe(recipeId, currentSource, filename);
      if (outcome.modified) {
        currentSource = outcome.newSource;
        totalChanges += outcome.changesCount;
        appliedRecipes.push({
          id: outcome.recipeId,
          name: outcome.recipeName,
          changesCount: outcome.changesCount,
          description: outcome.description
        });
        if (outcome.diff) {
          diffs.push(outcome.diff);
        }
      }
    }

    const overallDiff = currentSource !== sourceCode
      ? this.generateUnifiedDiff(filename, filename, sourceCode, currentSource)
      : '';

    return {
      modified: currentSource !== sourceCode,
      originalSource: sourceCode,
      newSource: currentSource,
      totalChanges,
      appliedRecipes,
      diff: overallDiff,
      individualDiffs: diffs
    };
  }

  /**
   * Runs recipes across an entire project directory
   * @param {string} projectDir - Path to project root
   * @param {Object} options - Configuration options
   */
  runProject(projectDir, options = {}) {
    const dryRun = options.dryRun !== undefined ? Boolean(options.dryRun) : !Boolean(options.applyInPlace);
    const applyInPlace = Boolean(options.applyInPlace);
    const outputPatchFile = options.outputPatchFile || options.outputPatch || null;

    let filesScanned = 0;
    let filesModified = 0;
    let totalChanges = 0;
    const recipeCounts = new Map();
    const diffs = [];
    const modifiedFiles = [];

    const walk = (dir) => {
      if (!fs.existsSync(dir)) return;
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        const relPath = path.relative(projectDir, fullPath).replace(/\\/g, '/');

        if (entry.isDirectory()) {
          if (!['node_modules', '.git', 'target', 'build', 'dist', '.idea'].includes(entry.name)) {
            walk(fullPath);
          }
        } else if (entry.isFile() && entry.name.endsWith('.java')) {
          filesScanned++;
          const originalCode = fs.readFileSync(fullPath, 'utf8');
          const outcome = this.runAllRecipes(originalCode, relPath, options);

          if (outcome.modified) {
            filesModified++;
            totalChanges += outcome.totalChanges;
            modifiedFiles.push({
              file: relPath,
              changes: outcome.totalChanges,
              applied: outcome.appliedRecipes
            });

            if (outcome.diff) {
              diffs.push(outcome.diff);
            }

            for (const r of outcome.appliedRecipes) {
              recipeCounts.set(r.id, (recipeCounts.get(r.id) || 0) + r.changesCount);
            }

            if (applyInPlace && !dryRun) {
              fs.writeFileSync(fullPath, outcome.newSource, 'utf8');
            }
          }
        }
      }
    };

    walk(projectDir);

    const fullPatch = diffs.join('\n');

    if (outputPatchFile && fullPatch) {
      const resolvedPatchPath = path.resolve(process.cwd(), outputPatchFile);
      fs.mkdirSync(path.dirname(resolvedPatchPath), { recursive: true });
      fs.writeFileSync(resolvedPatchPath, fullPatch, 'utf8');
    }

    return {
      dryRun,
      applyInPlace,
      filesScanned,
      filesModified,
      totalChanges,
      recipesSummary: Array.from(recipeCounts.entries()).map(([id, count]) => ({ id, count })),
      modifiedFiles,
      patch: fullPatch,
      patchWritten: Boolean(outputPatchFile && fullPatch)
    };
  }
}
