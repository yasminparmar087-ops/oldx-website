import test from 'node:test';
import assert from 'node:assert/strict';
import { BROWSER_ASSETS } from '../../scripts/build-static-assets.mjs';
import { readPreviewScripts } from '../preview-script-graph.mjs';

const { html, source, moduleSource } = await readPreviewScripts('store-preview.html');
const controller = moduleSource('features/stores/store-preview.mjs');

test('Store preview is visibly synthetic and restricts active browser capabilities', () => {
  assert.match(html, /Synthetic preview only/);
  assert.match(html, /form-action 'none'/);
  assert.match(html, /object-src 'none'/);
  assert.doesNotMatch(html, /https?:\/\/|firebase-env|firebase-config/);
});
test('Store display modules cannot read live data, submit, persist records or render HTML', () => {
  assert.doesNotMatch(source, /firebase-app|firebase-firestore|firebase-storage|initializeApp\s*\(|getFirestore\s*\(|\bfetch\s*\(|XMLHttpRequest|WebSocket\s*\(|sendBeacon|indexedDB|sessionStorage|\.innerHTML\s*=|\.submit\s*\(/);
  assert.doesNotMatch(controller, /\.setItem\s*\(/);
  assert.match(controller, /buildStoreCataloguePage/);
  assert.match(controller, /writeLocalePreference\(storage\(\), translator.locale\)/);
});
test('static allowlist packages the preview and its stylesheet but no future server contracts', () => {
  assert.ok(BROWSER_ASSETS.includes('store-preview.html'));
  assert.ok(BROWSER_ASSETS.includes('features/stores/store-preview.css'));
  assert.equal(BROWSER_ASSETS.some(path => path.includes('public-data-contract')), false);
  assert.equal(BROWSER_ASSETS.some(path => path.includes('/testing/') || path.includes('publication-fixtures')), false);
});
