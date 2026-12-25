/**
 * `createFieldCipher`: the plugin's encryption for plain data, without a
 * model. The important property is compatibility: what the cipher writes, a
 * model reads, and the other way round.
 */
import mongoose, { Schema } from 'mongoose';
import {
  createFieldCipher,
  DecryptionError,
  EncryptionConfigError,
  EncryptionStatics,
  mongooseEncryptionDecryption,
  UnsupportedOperationError,
} from '../src';
import { connect, disconnect, driver, ENVELOPE, KEY_1, KEY_2, SEARCH_KEY } from './database';

const KEYS = [{ id: 'k1', key: KEY_1 }];

beforeAll(connect);
afterAll(disconnect);

describe('createFieldCipher without a schema', () => {
  const cipher = createFieldCipher({ fields: ['email', 'address.street', 'tags'], keys: KEYS });

  test('round trip, without changing the input', () => {
    const input = {
      name: 'Alice',
      email: 'a@x.com',
      address: { street: 'Main St', city: 'Oslo' },
      tags: ['t1', 't2'],
    };
    const snapshot = JSON.stringify(input);
    const encrypted: any = cipher.encrypt(input);
    expect(JSON.stringify(input)).toBe(snapshot);
    expect(encrypted.name).toBe('Alice');
    expect(encrypted.email).toMatch(ENVELOPE);
    expect(encrypted.address.street).toMatch(ENVELOPE);
    expect(encrypted.address.city).toBe('Oslo');
    expect(encrypted.tags).toMatch(ENVELOPE); // without a schema an array is one value
    const frozen = JSON.parse(JSON.stringify(encrypted));
    expect(cipher.decrypt(frozen)).toEqual(input);
    expect(frozen.email).toMatch(ENVELOPE); // decrypt returns a copy
    expect(cipher.decrypt([encrypted])).toEqual([input]);
  });

  test('single values, and survives JSON (a queue message)', () => {
    const value = cipher.encryptValue('email', 'b@x.com');
    expect(cipher.decryptValue('email', value)).toBe('b@x.com');
    const message = JSON.stringify(cipher.encrypt({ email: 'c@x.com', when: 1 }));
    expect(cipher.decrypt(JSON.parse(message))).toEqual({ email: 'c@x.com', when: 1 });
    expect(() => cipher.encryptValue('name', 'x')).toThrow(EncryptionConfigError);
  });

  test('a wrong key or a changed value fails loudly', () => {
    const other = createFieldCipher({ fields: ['email'], keys: [{ id: 'k1', key: KEY_2 }] });
    const encrypted: any = cipher.encrypt({ email: 'a@x.com' });
    expect(() => other.decrypt(encrypted)).toThrow(DecryptionError);
    // Now and then the text ends with AA already: always change it.
    const end = encrypted.email.endsWith('AA') ? 'BB' : 'AA';
    const changed = { email: `${encrypted.email.slice(0, -2)}${end}` };
    expect(() => cipher.decrypt(changed)).toThrow(DecryptionError);
  });

  test('option errors', () => {
    expect(() => createFieldCipher({ keys: KEYS } as any)).toThrow(/either "fields"/);
    expect(() => createFieldCipher({ fields: ['a'], encryptAllExcept: ['b'], keys: KEYS })).toThrow(
      /either "fields"/,
    );
    expect(() => createFieldCipher({ encryptAllExcept: ['a'], keys: KEYS })).toThrow(/schema/);
    expect(() =>
      createFieldCipher({ fields: ['a'], searchable: ['a'], keys: KEYS, searchKey: SEARCH_KEY }),
    ).toThrow(/schema/);
    expect(() => createFieldCipher({ fields: ['a'], keys: KEYS, schema: {} })).toThrow(/schema/);
    expect(() => createFieldCipher({ fields: ['a'] })).toThrow(EncryptionConfigError);
    expect(() => createFieldCipher(undefined as any)).toThrow(EncryptionConfigError);
  });
});

describe('createFieldCipher with the schema of a model', () => {
  const definition = {
    name: String,
    email: { type: String, lowercase: true },
    tags: [String],
    contacts: [{ phone: String }],
  };
  const options = {
    fields: ['email', 'tags', 'contacts.phone'],
    keys: KEYS,
    searchable: ['email'],
    searchKey: SEARCH_KEY,
  };
  const schema = new Schema(definition);
  schema.plugin(mongooseEncryptionDecryption as any, options);
  const User = mongoose.model('CipherUser', schema) as unknown as mongoose.Model<any> &
    EncryptionStatics;
  const cipherSchema = new Schema(definition);
  const indexesBefore = cipherSchema.indexes().length;
  const cipher = createFieldCipher({ ...options, schema: cipherSchema });

  test('the cipher does not change the schema', () => {
    expect(cipherSchema.indexes()).toHaveLength(indexesBefore);
  });

  test('what the cipher writes, the model reads and finds', async () => {
    const doc: any = cipher.encrypt({
      _id: new mongoose.Types.ObjectId(),
      name: 'from-cipher',
      email: 'Cipher@X.com', // the schema's lowercase setter applies, as in the plugin
      tags: ['a', 'b'],
      contacts: [{ phone: '555' }],
    });
    expect(doc.tags[0]).toMatch(ENVELOPE); // element by element, as the plugin does
    expect(doc.email__bidx).toBe(User.blindIndex('email', 'cipher@x.com'));
    await driver(User).insertOne(doc);
    const read: any = await User.findOne({ email: 'cipher@x.com' }).lean();
    expect(read).toMatchObject({ name: 'from-cipher', email: 'cipher@x.com', tags: ['a', 'b'] });
    expect(read.contacts[0].phone).toBe('555');
  });

  test('what the model writes, the cipher reads', async () => {
    const created = await User.create({ name: 'from-model', email: 'm@x.com', tags: ['z'] });
    const raw = await driver(User).findOne({ _id: created._id });
    const plain: any = cipher.decrypt(raw);
    expect(plain.email).toBe('m@x.com');
    expect(plain.tags).toEqual(['z']);
    expect(plain.email__bidx).toBeUndefined();
    // Query with the plain driver through the search hash.
    const found = await driver(User).findOne({
      email__bidx: cipher.blindIndex('email', 'm@x.com'),
    });
    expect(String(found._id)).toBe(String(created._id));
    expect(() => cipher.blindIndex('tags', 'z')).toThrow(/not searchable/);
  });

  test('encryptAllExcept and bindToDocument work the same as in the plugin', () => {
    const bound = createFieldCipher({
      schema: new Schema({ name: String, ssn: String }),
      encryptAllExcept: ['name'],
      keys: KEYS,
      bindToDocument: true,
    });
    const id = new mongoose.Types.ObjectId();
    const encrypted: any = bound.encrypt({ _id: id, name: 'n', ssn: '123' });
    expect(encrypted.ssn).toMatch(/^med2d\.k1\./);
    expect(bound.decrypt(encrypted)).toEqual({ _id: id, name: 'n', ssn: '123' });
    expect(() => bound.decrypt({ ...encrypted, _id: new mongoose.Types.ObjectId() })).toThrow(
      DecryptionError,
    );
    expect(() => bound.encrypt({ ssn: 'no id' })).toThrow(UnsupportedOperationError);
    const value = bound.encryptValue('ssn', '456', id);
    expect(bound.decryptValue('ssn', value, id)).toBe('456');
    expect(() => bound.decryptValue('ssn', value)).toThrow(/keep _id/);
  });
});
