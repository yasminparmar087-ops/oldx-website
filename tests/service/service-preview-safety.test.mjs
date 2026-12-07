import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { BROWSER_ASSETS } from '../../scripts/build-static-assets.mjs';

const root = new URL('../../', import.meta.url);
const page = new URL('service-preview.html', root);
const html = await readFile(page, 'utf8');
const graph = new Map();

async function visit(specifier, importer) {
  assert.match(specifier, /^\.{1,2}\//, `Non-relative Service preview dependency in ${importer.pathname}`);
  const url = new URL(specifier, importer);
  assert.ok(url.href.startsWith(root.href) && BROWSER_ASSETS.includes(url.href.slice(root.href.length)),
    `Unexpected Service preview dependency: ${url.href}`);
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
    assert.ok(literal, `Non-literal Service preview import in ${importer.pathname}`);
    await visit(literal[2], importer);
  }
}

for (const [, attributes, inline] of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)) {
  const src = attributes.match(/(?:^|\s)src\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'<>]+))/i);
  if (src) await visit(src[1] ?? src[2] ?? src[3], page);
  else await visitImports(inline, page);
}
const controller = graph.get(new URL('features/service-providers/service-preview.mjs', root).href);
const source = [html, ...graph.values()].join('\n');

test('Service preview is prominently identified as demo-only', () => {
  assert.match(html, /UI PREVIEW ONLY/);
  assert.match(html, /કોઈ વાસ્તવિક પ્રોફાઇલ, ફોન નંબર, મેસેજ કે ડેટાબેઝ જોડાયેલ નથી/);
  assert.match(html, /No live Firestore reads\/writes/);
});

test('Service preview does not connect to Firebase or remote APIs', () => {
  assert.doesNotMatch(source, /firebase-app|firebase-firestore|firebase-storage|getFirestore\s*\(|getStorage\s*\(|initializeApp\s*\(/i);
  assert.doesNotMatch(source, /\bfetch\s*\(|XMLHttpRequest|WebSocket\s*\(/);
});

test('Contact actions remain disabled in the demo', () => {
  for (const key of ['callAction', 'whatsappAction', 'messageAction']) {
    assert.match(html, new RegExp('<button class="btn contact-demo" disabled[^>]*data-i18n="' + key + '"'));
  }
});

test('Public phone and WhatsApp consent default to off', () => {
  assert.match(html, /id="allowPhone" type="checkbox"(?![^>]*\bchecked\b)/);
  assert.match(html, /id="allowWhatsapp" type="checkbox"(?![^>]*\bchecked\b)/);
});

test('Dynamic profile text and service labels use safe DOM text APIs', () => {
  assert.match(source, /tag\.textContent\s*=\s*service/);
  assert.match(source, /\$\("pServices"\)\.replaceChildren\(\.\.\.serviceTags\)/);
  assert.doesNotMatch(source, /\.innerHTML\s*=/);
});

test('Local form has no persistence/publication path; only the separate locale preference is stored', () => {
  assert.match(html, /type="module" src="\.\/features\/service-providers\/service-preview\.mjs"/);
  assert.match(source, /inspectProviderPreviewDraft/);
  assert.doesNotMatch(source, /sessionStorage|indexedDB|sendBeacon|\.submit\s*\(/);
  assert.doesNotMatch(controller, /\.setItem\s*\(/);
  assert.match(controller, /writeLocalePreference\(preferenceStorage\(\), translator\.locale\)/);
  assert.match(html, /id="providerForm" novalidate/);
  assert.match(html, /id="validationStatus" role="status"/);
});
