// @author kongweiguang
// Run the exact JXA plan builder with an in-memory Foundation substitute; no Mac or network is used.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');

// The source is extracted from the shipped script so a regression in its actual plan fails here.
function loadPlan(sourcePath, config) {
    const source = fs.readFileSync(sourcePath, 'utf8');
    const match = source.match(/<<'JXA'\r?\n([\s\S]*?)\r?\nJXA/);
    assert.ok(match, 'missing JXA plan builder');
    const bridge = (value) => value;
    bridge.NSUTF8StringEncoding = 4;
    bridge.NSString = {
        stringWithContentsOfFileEncodingError(path) {
            assert.equal(path, 'fixture.json');
            return {isNil: () => false, value: JSON.stringify(config)};
        },
    };
    const context = {
        $: bridge,
        ObjC: {import() {}, unwrap(value) { return value.value; }},
        injected: false,
    };
    vm.runInNewContext(match[1], context, {timeout: 1000});
    return context;
}

const input = {
    machine_uuid: '11111111-1111-4111-8111-111111111111',
    exec: {allowed_programs: ['uname']},
    files: {roots: []},
    apps: {},
    transfer: {
        staging_root: '/fixture/staging', source_root: '/fixture/out',
        download_root: '/fixture/in', text_sync: {adapter: 'system', direction: 'host_to_guest'},
    },
};
const context = loadPlan(process.argv[2], input);
const list = JSON.parse(context.run(['fixture.json', '1', '2', '', '']));
assert.deepEqual(list.transfer.plan, [{op: 'open_data'}, {op: 'list_share', mount_index: 2}, {op: 'close_data'}]);
assert.equal('exec' in list, false);
assert.equal('files' in list, false);
assert.equal(list.transfer.text_sync.adapter, 'system');
assert.equal(list.transfer.text_sync.direction, 'host_to_guest');
const path = 'dir/quote";globalThis.injected=true;文件.txt';
const fetch = JSON.parse(context.run(['fixture.json', '2', '1', path, '']));
assert.equal(fetch.transfer.plan[1].op, 'fetch_share');
assert.equal(fetch.transfer.plan[1].path, path);
assert.equal(fetch.transfer.plan[1].mount_index, 1);
assert.equal(context.injected, false);
const upload = JSON.parse(context.run(['fixture.json', '3', '0', 'dir/input.txt', 'input.txt']));
assert.deepEqual(upload.transfer.plan[1], {op: 'send_file', path: 'dir/input.txt', name: 'input.txt'});
assert.throws(() => context.run(['fixture.json', '9', '0', 'x', '']));
const noShare = loadPlan(process.argv[2], {machine_uuid: input.machine_uuid});
assert.throws(() => noShare.run(['fixture.json', '1', '0', '', '']));
console.log('PASS: share plan uses fixed operations, scoped data and literal path arguments');
