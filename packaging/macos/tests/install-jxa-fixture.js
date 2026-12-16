// @author kongweiguang
// Exercise the shipped JXA helpers with in-memory Foundation stand-ins, without starting macOS services.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');

// Extract the actual helper blocks so the test tracks the code shipped in Install.command.
function loadHelpers(path, machine) {
    const script = fs.readFileSync(path, 'utf8');
    const blocks = [...script.matchAll(/<<'JXA'\r?\n([\s\S]*?)\r?\nJXA/g)].map(match => match[1]);
    assert.equal(blocks.length, 2);
    const calls = [];
    let shouldMove = true;
    const bridge = value => value;
    bridge.NSUTF8StringEncoding = 4;
    bridge.NSFileManager = {defaultManager: {
        moveItemAtPathToPathError(source, target, error) {
            calls.push([source, target, error]);
            return shouldMove;
        },
    }};
    bridge.NSString = {stringWithContentsOfFileEncodingError(path, encoding, error) {
        calls.push([path, encoding, error]);
        return {isNil: () => false, value: JSON.stringify({machine_uuid: machine})};
    }};
    const makeContext = () => ({$: bridge, ObjC: {import() {}, unwrap: value => value.value}, injected: false});
    const publish = makeContext();
    const legacy = makeContext();
    vm.runInNewContext(blocks[0], publish, {timeout: 1000});
    vm.runInNewContext(blocks[1], legacy, {timeout: 1000});
    return {publish, legacy, calls, denyMove: () => { shouldMove = false; }};
}

const test = loadHelpers(process.argv[2], '11111111-1111-4111-8111-111111111111');
const target = 'dir/";globalThis.injected=true;路径';
test.publish.run(['source', target]);
assert.deepEqual(test.calls[0], ['source', target, null]);
assert.equal(test.publish.injected, false);
test.denyMove();
assert.throws(() => test.publish.run(['source', target]));
assert.equal(test.legacy.run(['config.json']), '11111111-1111-4111-8111-111111111111');
assert.deepEqual(test.calls[2], ['config.json', 4, null]);
assert.throws(() => test.legacy.run([]));
const invalid = loadHelpers(process.argv[2], 'bad-machine');
assert.throws(() => invalid.legacy.run(['config.json']));
console.log('PASS: installer JXA passes paths as data and fails closed on move or UUID errors');
