import { translate } from "@/lib/i18n";
// A minimal key-value store on IndexedDB, for this device's encryption state.
// Values are either CryptoKeys (stored as non-extractable keys) or strings that
// are already encrypted: nothing secret is stored in the clear.

const DB_NAME = "messenger-e2ee";
const STORE = "kv";

let dbPromise: Promise<IDBDatabase> | null = null;

function open(): Promise<IDBDatabase> {
  dbPromise ??= new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => {
      dbPromise = null;
      reject(req.error ?? new Error(translate("errors.storageOpen")));
    };
  });
  return dbPromise;
}

async function run<T>(mode: IDBTransactionMode, fn: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, mode);
    const req = fn(tx.objectStore(STORE));
    tx.oncomplete = () => resolve(req.result);
    tx.onerror = tx.onabort = () => reject(tx.error ?? new Error(translate("errors.storage")));
  });
}

export const idbGet = <T>(key: string) => run<T | undefined>("readonly", (s) => s.get(key) as IDBRequest<T | undefined>);
export const idbSet = (key: string, value: unknown) => run("readwrite", (s) => s.put(value, key)).then(() => undefined);
export const idbDelete = (key: string) => run("readwrite", (s) => s.delete(key)).then(() => undefined);

/** Every key starting with `prefix`. */
export const idbKeys = (prefix: string) =>
  run<IDBValidKey[]>("readonly", (s) => s.getAllKeys(IDBKeyRange.bound(prefix, prefix + "￿"))).then((keys) => keys.map(String));

export async function idbDeletePrefix(prefix: string) {
  await run("readwrite", (s) => s.delete(IDBKeyRange.bound(prefix, prefix + "￿")));
}
