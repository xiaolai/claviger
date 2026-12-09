// Operation metadata is sealed under the vault key. The optional Blob already contains
// authenticated ciphertext. The account scope is a digest and the local ID is random.
async function recovery(mode, run) {
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open("claviger-attachment-recovery", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("pending");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
    request.onblocked = () => {
      reject(Error("The attachment recovery store is busy."));
      request.onsuccess = () => request.result.close();
    };
  });
  try {
    return await new Promise((resolve, reject) => {
      const txn = db.transaction("pending", mode, { durability: "strict" });
      const store = txn.objectStore("pending");
      const query = run(store);
      txn.oncomplete = () => resolve(query.result);
      txn.onabort = () => reject(txn.error ?? Error("The attachment recovery store could not be updated."));
    });
  } finally {
    db.close();
  }
}

export function readAttachmentRecovery(scope) {
  return recovery("readonly", (store) => store.get(scope));
}

export function retainAttachmentRecovery(scope, record) {
  return recovery("readwrite", (store) => store.add(record, scope));
}

export function clearAttachmentRecovery(scope, expectedID) {
  return recovery("readwrite", (store) => {
    const current = store.get(scope);
    current.onsuccess = () => {
      if (current.result?.id === expectedID) store.delete(scope);
    };
    return current;
  });
}

export async function attachmentDigest(input) {
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", input));
  return Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
