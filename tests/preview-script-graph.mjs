import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BROWSER_ASSETS } from '../scripts/build-static-assets.mjs';

const root = new URL('../', import.meta.url);

export async function readPreviewScripts(entry) {
  const page = new URL(entry, root);
  const html = await readFile(page, 'utf8');
  const graph = new Map();

  async function visit(specifier, importer) {
    assert.match(specifier, /^\.{1,2}\//, `Non-relative preview dependency in ${importer.pathname}`);
    const url = new URL(specifier, importer);
    assert.ok(url.href.startsWith(root.href) && BROWSER_ASSETS.includes(url.href.slice(root.href.length)),
      `Unexpected preview dependency: ${url.href}`);
    if (graph.has(url.href)) return;
    const moduleSource = await readFile(url, 'utf8');
    graph.set(url.href, moduleSource);
    await visitImports(moduleSource, url);
  }

  async function visitImports(moduleSource, importer) {
    // Follow static imports, re-exports, side-effect imports and lazy locale modules.
    for (const [, , specifier] of moduleSource.matchAll(/\b(?:from|import)\s*(['"])([^'"\r\n]+)\1/g)) {
      await visit(specifier, importer);
    }
    for (const match of moduleSource.matchAll(/\bimport\s*\(\s*/g)) {
      const literal = moduleSource.slice(match.index + match[0].length).match(/^(['"])([^'"\r\n]+)\1\s*[,)]/);
      assert.ok(literal, `Non-literal preview import in ${importer.pathname}`);
      await visit(literal[2], importer);
    }
  }

  for (const [, attributes, inline] of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)) {
    const src = attributes.match(/(?:^|\s)src\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'<>]+))/i);
    if (src) await visit(src[1] ?? src[2] ?? src[3], page);
    else await visitImports(inline, page);
  }
  return { html, source: [html, ...graph.values()].join('\n'), moduleSource: path => graph.get(new URL(path, root).href) };
}
