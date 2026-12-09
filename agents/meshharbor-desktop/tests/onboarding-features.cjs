// SPDX-License-Identifier: MPL-2.0
// No browser or desktop interaction: exercise the real native picker with a tiny DOM.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

class Element {
  constructor(tag) { this.tag = tag; this.children = []; this.style = {}; this.events = {}; }
  append(...children) { this.children.push(...children); }
  appendChild(child) { this.append(child); }
  addEventListener(name, callback) { this.events[name] = callback; }
}

function collectCheckboxes(node, out = []) {
  if (!node || typeof node !== 'object') return out;
  if (node.tag === 'input' && node.type === 'checkbox') out.push(node);
  for (const ch of node.children || []) collectCheckboxes(ch, out);
  return out;
}

const context = {
  window: { MeshHarbor: {} },
  document: {
    createElement: (tag) => new Element(tag),
    createTextNode: (text) => ({ text }),
    addEventListener() {},
  },
};
// Expose only the existing closure-private picker in the isolated test realm.
const source = fs.readFileSync(path.join(__dirname, '../src/front/onboarding.js'), 'utf8');
assert(source.includes('  async function refreshInvitations()'));
vm.runInNewContext(
  source.replace(
    '  async function refreshInvitations()',
    '  window.testPicker = featurePicker;\n  async function refreshInvitations()',
  ),
  context,
);

function picker(initial) {
  const parent = new Element('div');
  const selected = context.window.testPicker(parent, initial);
  const inputs = collectCheckboxes(parent);
  return { selected, inputs };
}

const fresh = picker(null);
assert.equal(fresh.selected(), 'desktop_view,desktop_control,clipboard,files');
fresh.inputs[0].checked = false;
fresh.inputs[0].events.change();
assert.equal(fresh.selected(), 'files');
assert(fresh.inputs[1].disabled && fresh.inputs[2].disabled);
assert.equal(picker({}).selected(), 'none', 'legacy unknown scope must never default all');
assert.equal(picker({ ssh: true }).selected(), 'ssh', 'existing selection is exact');
console.log('native invitation picker: defaults, exact legacy scope, and dependent permissions passed');
