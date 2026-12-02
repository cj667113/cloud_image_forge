'use strict';

const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const file = join(__dirname, '../forge/static/access.js');
function access(overrides = {}) {
  const ctx = vm.createContext({document:{addEventListener() {}}, atob, btoa, TextDecoder, ...overrides});
  vm.runInContext(readFileSync(file, 'utf8'), ctx, {filename:file});
  return ctx;
}

test('server upgrade defaults only for eligible guests on the matching worker and is reviewable without key changes', () => {
  let checked = true;
  const ctx = access({state:{health:{engine:{worker_arch:'x86_64'}}}, normalizeArchitecture:String,
    helpHint:() => '', esc:String, sourceArchitecture:() => 'x86_64', $$:() => [],
    $:s => s === '#ssh-modernize-server:enabled:checked' && checked ? {} : null});
  const guest = {os:{arch:'x86_64'}, ssh_access:{launch:'el5-sysv', modern_server:{status:'eligible'}}};
  assert.match(ctx.renderSshServerUpgrade(guest), /id="ssh-modernize-server" checked/);
  assert.equal(ctx.getSshAccessConfig().modernize_server, true);
  assert.match(ctx.sshAccessReview(ctx.getSshAccessConfig()).join('\n'), /Upgrade the SSH server/);
  checked = false;
  assert.equal(ctx.getSshAccessConfig(), null);
  ctx.state.health.engine.worker_arch = 'aarch64';
  assert.match(ctx.renderSshServerUpgrade(guest), /id="ssh-modernize-server" disabled/);
  assert.match(ctx.renderSshServerUpgrade({ssh_access:{launch:'el5-sysv'}}), /Refresh inspection/);
  assert.equal(ctx.renderSshServerUpgrade({ssh_access:{launch:'systemd'}}), '');
});

test('User access does not request a future instance address', () => {
  const ctx = access({icon:() => '', helpHint:() => '', esc:String});
  const html = ctx.renderSshAccess({ssh_access:{sshd_present:true}});
  assert.match(html, /Add user/);
  assert.doesNotMatch(html, /SSH connection|hostname|private key path/i);
});

function accountForm() {
  const row = {
    dataset:{}, '[data-ssh-username]':{value:'operator'}, '[data-ssh-create]':{checked:false},
    '[data-ssh-admin]':{checked:false}, '[data-ssh-keys]':{value:''}, '.ssh-fingerprints':{open:false},
  };
  const ctx = access({
    $:(selector, root) => root?.[selector],
    $$:selector => selector === '.ssh-user-row' ? [row] : [],
    state:{health:{engine:{worker_arch:'x86_64'}}}, normalizeArchitecture:String,
    sourceArchitecture:() => 'x86_64', studioImage:() => ({inspection:{ssh_access:{users:[]}}}),
    editorError:message => new Error(message), crypto:{},
  });
  return {row, ctx};
}

test('an existing user may receive only an explicit sudo grant', () => {
  const {row,ctx} = accountForm();
  assert.throws(() => ctx.getSshAccessConfig(), /Add a public key or grant administrator access/);
  row['[data-ssh-admin]'].checked = true;
  const config = ctx.getSshAccessConfig();
  assert.deepEqual(JSON.parse(JSON.stringify(config.users)), [
    {username:'operator', create:false, authorized_keys:[], grant_admin:true},
  ]);
  assert.equal(ctx.captureSshAccessDraft()[0].grant_admin, true);
  assert.match(ctx.sshAccessReview(config).join('\n'), /operator · Grant administrator access \(passwordless sudo as root\)/);
  row['[data-ssh-username]'].value = 'root';
  assert.throws(() => ctx.getSshAccessConfig(), /Add a public key for root/);
});

test('creating an administrator requires a login key and grants default to off', () => {
  const {row,ctx} = accountForm();
  const keyType = Buffer.from('ssh-ed25519');
  const wire = Buffer.concat([Buffer.from([0,0,0,keyType.length]),keyType,Buffer.from([0,0,0,32]),Buffer.alloc(32,1)]);
  const key = 'ssh-ed25519 ' + wire.toString('base64');
  row['[data-ssh-create]'].checked = true;
  row['[data-ssh-admin]'].checked = true;
  assert.throws(() => ctx.getSshAccessConfig(), /public key for the new user/);
  row['[data-ssh-keys]'].value = key;
  assert.equal(ctx.getSshAccessConfig().users[0].grant_admin, true);
  row['[data-ssh-admin]'].checked = false;
  const config = ctx.getSshAccessConfig();
  assert.deepEqual(JSON.parse(JSON.stringify(config.users)), [
    {username:'operator', create:true, authorized_keys:[key]},
  ]);
  assert.doesNotMatch(ctx.sshAccessReview(config).join('\n'), /administrator|sudo/);
});
