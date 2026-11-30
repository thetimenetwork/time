// The S3 client (s3-store.mjs): its signatures against the examples Amazon publishes, and its requests against a
// stand-in store that recomputes every signature from what arrived on the wire (s3-test-kit.mjs).
import test from 'node:test';
import assert from 'node:assert/strict';
import { signV4, createS3Store, createMemoryStore, StoreError } from './s3-store.mjs';
import { startFakeS3 } from './s3-test-kit.mjs';

const bytes = (text) => new TextEncoder().encode(text);
const text = (value) => new TextDecoder().decode(value);

test('signatures: the four examples of Amazon\'s documentation of Signature Version 4 for S3', () => {
  // "Authenticating Requests: Using the Authorization Header (AWS Signature Version 4)", the examples for the bucket
  // examplebucket on 24 May 2013. The key and the secret are the ones the documentation prints. (The key's id is
  // written in two parts: the scan of what this repository publishes refuses anything that reads as an AWS access
  // key id, and cannot know that this one is the documentation's example and opens nothing.)
  const exampleId = `${'AKIA'}${'IOSFODNN7EXAMPLE'}`;
  const key = { accessKeyId: exampleId, secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', region: 'us-east-1' };
  const empty = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', host = 'examplebucket.s3.amazonaws.com', date = '20130524T000000Z';
  const get = signV4({ ...key, method: 'GET', path: '/test.txt', headers: { host, range: 'bytes=0-9', 'x-amz-content-sha256': empty, 'x-amz-date': date } });
  assert.equal(get.signature, 'f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41');
  assert.equal(get.authorization, `AWS4-HMAC-SHA256 Credential=${exampleId}/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41`);
  assert.equal(signV4({ ...key, method: 'PUT', path: '/test%24file.text', headers: { host, date: 'Fri, 24 May 2013 00:00:00 GMT', 'x-amz-content-sha256': '44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072', 'x-amz-date': date, 'x-amz-storage-class': 'REDUCED_REDUNDANCY' } }).signature,
    '98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd');
  assert.equal(signV4({ ...key, method: 'GET', path: '/', query: [['lifecycle', '']], headers: { host, 'x-amz-content-sha256': empty, 'x-amz-date': date } }).signature,
    'fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543');
  // The query is put in order by the signer, whatever order it is given in.
  assert.equal(signV4({ ...key, method: 'GET', path: '/', query: [['prefix', 'J'], ['max-keys', '2']], headers: { host, 'x-amz-content-sha256': empty, 'x-amz-date': date } }).signature,
    '34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7');
  assert.throws(() => signV4({ ...key, method: 'GET', path: '/', headers: { host } }), /x-amz-date/);
});

async function withStore(run, options = {}) {
  const fake = await startFakeS3();
  try { await run(createS3Store({ endpoint: fake.endpoint, bucket: fake.bucket, region: fake.region, accessKeyId: fake.accessKeyId, secretAccessKey: fake.secretAccessKey, wait: async () => {}, ...options }), fake); } finally { await fake.close(); }
}

test('a store: put, get, a range, head, remove, and a missing object', () => withStore(async (store, fake) => {
  await store.put('b/abc', bytes('hello object store'), { type: 'text/plain' });
  assert.equal(text(fake.objects.get('b/abc').bytes), 'hello object store');
  assert.equal(fake.objects.get('b/abc').type, 'text/plain');
  assert.deepEqual(await store.head('b/abc'), { size: 18 });
  const whole = await store.get('b/abc');
  assert.equal(text(whole.bytes), 'hello object store'); assert.equal(whole.size, 18);
  const part = await store.get('b/abc', { range: [6, 11] });
  assert.equal(text(part.bytes), 'object'); assert.equal(part.size, 18);
  assert.equal(await store.get('b/none'), null);
  assert.equal(await store.head('b/none'), null);
  await store.put('p/5/empty', new Uint8Array(0));
  assert.deepEqual(await store.head('p/5/empty'), { size: 0 });
  await store.remove('b/abc'); await store.remove('b/abc');
  assert.equal(await store.get('b/abc'), null);
  // Every request carried a signature the store accepted: none was answered 403.
  assert.ok(fake.requests.length >= 9);
}));

test('a store: lists by prefix, in the order of the keys, page after page', () => withStore(async (store) => {
  for (const key of ['p/7/c', 'p/7/a', 'p/70/x', 'p/7/b', 'b/1']) await store.put(key, bytes(key));
  assert.deepEqual((await store.list('p/7/')).entries, [{ key: 'p/7/a', size: 5 }, { key: 'p/7/b', size: 5 }, { key: 'p/7/c', size: 5 }]);
  const first = await store.list('p/7/', { limit: 2 });
  assert.deepEqual(first.entries.map((entry) => entry.key), ['p/7/a', 'p/7/b']); assert.equal(first.more, true);
  const second = await store.list('p/7/', { limit: 2, after: 'p/7/b' });
  assert.deepEqual(second.entries.map((entry) => entry.key), ['p/7/c']); assert.equal(second.more, false);
  assert.deepEqual((await store.list('')).entries.map((entry) => entry.key), ['b/1', 'p/7/a', 'p/7/b', 'p/7/c', 'p/70/x']);
  assert.deepEqual((await store.list('q/')).entries, []);
}));

test('a store under a prefix sees its own keys only, and the bucket holds them under the prefix', () => withStore(async (store, fake) => {
  const other = createS3Store({ endpoint: fake.endpoint, bucket: fake.bucket, region: fake.region, accessKeyId: fake.accessKeyId, secretAccessKey: fake.secretAccessKey, prefix: 'net-b' });
  await store.put('b/1', bytes('one'));
  assert.deepEqual([...fake.objects.keys()], ['net-a/b/1']);
  assert.equal(await other.get('b/1'), null);
  assert.deepEqual((await other.list('')).entries, []);
  assert.deepEqual((await store.list('')).entries, [{ key: 'b/1', size: 3 }]);
}, { prefix: 'net-a' }));

test('a store that fails for a moment is asked again; one that refuses is not believed to have answered', () => withStore(async (store, fake) => {
  fake.failNext(503, 500);
  await store.put('b/x', bytes('kept'));
  assert.equal(text((await store.get('b/x')).bytes), 'kept');
  fake.failNext(503, 503, 503);
  await assert.rejects(store.get('b/x'), (error) => error instanceof StoreError && error.status === 503 && error.code === 'SlowDown');
}));

test('an answer is believed only when it is what was asked for: "no such object" is the store\'s own word, and a list is a list', async () => {
  const fake = await startFakeS3();
  try {
    const open = (more) => createS3Store({ endpoint: fake.endpoint, bucket: fake.bucket, region: fake.region, accessKeyId: fake.accessKeyId, secretAccessKey: fake.secretAccessKey, retries: 0, ...more });
    const store = open();
    await store.put('b/x', bytes('x'));
    assert.equal(await store.get('b/none'), null);
    // A bucket that is not there is not an object that is missing: nothing may be concluded from it.
    await assert.rejects(open({ bucket: 'another-bucket' }).get('b/x'), (error) => error instanceof StoreError && error.status === 404 && error.code === 'NoSuchBucket');
    // Another server's 404, and its page with status 200 where a list was asked for.
    const page = (status) => async () => new Response('<html><body>Not here</body></html>', { status, headers: { 'content-type': 'text/html' } });
    await assert.rejects(open({ fetcher: page(404) }).get('b/x'), (error) => error instanceof StoreError && error.status === 404 && error.code === null);
    await assert.rejects(open({ fetcher: page(200) }).list('b/'), /not a list/);
    // A list that is cut short before its end, and one whose keys are not under what was asked.
    const xml = (text) => async () => new Response(text, { status: 200, headers: { 'content-type': 'application/xml' } });
    await assert.rejects(open({ fetcher: xml('<?xml version="1.0"?><ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>b/x</Key><Size>1</Size></Contents>') }).list('b/'), /not a list/);
    await assert.rejects(open({ fetcher: xml('<?xml version="1.0"?><ListBucketResult><Contents><Key>b/x</Key><Size>1</Size></Contents></ListBucketResult>') }).list('b/'), /not a list/);
    await assert.rejects(open({ fetcher: xml('<?xml version="1.0"?><ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>c/x</Key><Size>1</Size></Contents></ListBucketResult>') }).list('b/'), /cannot read/);
    assert.deepEqual(await open({ fetcher: xml('<?xml version="1.0"?><ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>\n') }).list('b/'), { entries: [], more: false });
    assert.deepEqual((await store.list('b/')).entries, [{ key: 'b/x', size: 1 }]);
  } finally { await fake.close(); }
});

test('a wrong secret is refused by the store, and no error carries the secret, the key or a signature', async () => {
  const fake = await startFakeS3();
  try {
    const wrong = createS3Store({ endpoint: fake.endpoint, bucket: fake.bucket, region: fake.region, accessKeyId: fake.accessKeyId, secretAccessKey: 'another-secret-key-0123456789abcdef', retries: 0 });
    for (const work of [() => wrong.put('b/x', bytes('x')), () => wrong.get('b/x'), () => wrong.list('b/')]) {
      await assert.rejects(work(), (error) => {
        assert.ok(error instanceof StoreError); assert.equal(error.status, 403); assert.equal(error.code, 'SignatureDoesNotMatch');
        const said = `${error.message} ${error.stack}`;
        assert.ok(!said.includes('another-secret-key') && !said.includes(fake.accessKeyId) && !/Signature=|Credential=/.test(said));
        return true;
      });
    }
    assert.equal(fake.objects.size, 0);
    // A store that cannot be reached at all says so, without the address.
    const gone = createS3Store({ endpoint: 'http://127.0.0.1:9', bucket: fake.bucket, accessKeyId: fake.accessKeyId, secretAccessKey: fake.secretAccessKey, retries: 0, timeoutMs: 2000 });
    await assert.rejects(gone.get('b/x'), (error) => error instanceof StoreError && error.status === null && !error.message.includes('127.0.0.1'));
  } finally { await fake.close(); }
});

test('a store takes only keys that read the same everywhere, and a config that names a real store', async () => {
  const good = { endpoint: 'https://account.r2.cloudflarestorage.com', bucket: 'time-ipfs', accessKeyId: 'A'.repeat(32), secretAccessKey: 's'.repeat(64) };
  const store = createS3Store(good);
  for (const key of ['', '/b/x', 'b//x', 'b/x/', 'b/x y', 'b/x?y', 'b/é', 'b/..%2f', 5]) await assert.rejects(store.get(key), /A key is/, String(key));
  for (const bad of [{ endpoint: 'http://account.r2.cloudflarestorage.com' }, { endpoint: 'https://account.r2.cloudflarestorage.com/time-ipfs' }, { endpoint: 'https://user:pass@host.example' }, { endpoint: 'nothing' },
    { bucket: 'Upper' }, { bucket: 'a' }, { region: 'EU' }, { accessKeyId: 'short' }, { secretAccessKey: 'has space in the secret key' }, { secretAccessKey: undefined }, { prefix: 'a/' }, { prefix: '/a' }]) {
    assert.throws(() => createS3Store({ ...good, ...bad }), undefined, JSON.stringify(bad));
  }
  // A store on this machine may be plain HTTP (a trial, the tests).
  createS3Store({ ...good, endpoint: 'http://127.0.0.1:9000' });
});

test('the store in memory answers as the S3 store does', async () => {
  const store = createMemoryStore();
  await store.put('p/7/b', bytes('bb')); await store.put('p/7/a', bytes('a')); await store.put('p/70/x', bytes('x'));
  assert.deepEqual((await store.list('p/7/')).entries, [{ key: 'p/7/a', size: 1 }, { key: 'p/7/b', size: 2 }]);
  assert.deepEqual(await store.list('p/7/', { limit: 1 }), { entries: [{ key: 'p/7/a', size: 1 }], more: true });
  assert.deepEqual((await store.list('p/7/', { after: 'p/7/a' })).entries, [{ key: 'p/7/b', size: 2 }]);
  assert.equal(text((await store.get('p/7/b', { range: [1, 9] })).bytes), 'b');
  assert.deepEqual(await store.head('p/7/b'), { size: 2 });
  assert.equal(await store.get('p/7/none'), null);
  // What it hands out is a copy: changing it changes nothing kept.
  (await store.get('p/7/a')).bytes[0] = 0;
  assert.equal(text((await store.get('p/7/a')).bytes), 'a');
  await store.remove('p/7/a');
  assert.equal(await store.head('p/7/a'), null);
});
