const assert = require('node:assert/strict');
const Module = require('node:module');
const test = require('node:test');
const vm = require('node:vm');

const originalLoad = Module._load;
Module._load = function (request, parent, isMain) {
  if (request === 'vscode') return {};
  return originalLoad.call(this, request, parent, isMain);
};
let renderIgnorePreview;
try {
  ({ renderIgnorePreview } = require('../extension.js'));
} finally {
  Module._load = originalLoad;
}

function createDocument() {
  const elements = new Map();
  return {
    elements,
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, createElement('tbody'));
      return elements.get(id);
    },
    createElement(tag) {
      return createElement(tag);
    }
  };
}

function createElement(tag) {
  return {
    tag,
    children: [],
    className: '',
    textContent: '',
    append(...items) { this.children.push(...items); },
    appendChild(item) { this.children.push(item); }
  };
}

test('ignore preview renders every table row from callback-provided cells', () => {
  const report = {
    current: { included_files: 3, included_bytes: 30 },
    proposed: { included_files: 4, included_bytes: 40 },
    newly_included: [{ path: 'new.txt', size: 10 }],
    newly_excluded: [{ path: 'private.pem', size: 20 }],
    new_findings: [{ severity: 'high', rule: 'secret', path: 'private.pem', message: 'Sensitive path' }],
    newly_broken_copy_sources: [{ line: 7, instruction: 'COPY', source: 'private.pem', status: 'EXCLUDED' }]
  };
  const html = renderIgnorePreview(report);
  const match = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/);
  assert.ok(match, 'preview must contain its nonce-protected rendering script');
  const document = createDocument();
  vm.runInNewContext(match[1], { document });
  for (const id of ['included', 'excluded', 'findings', 'copy']) {
    assert.equal(document.getElementById(id).children.length, 1, `expected one rendered row in ${id}`);
  }
  assert.equal(document.getElementById('included').children[0].children[0].textContent, 'new.txt');
});
