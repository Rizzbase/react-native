// Node platform adapter. Used by the test suite and handy for
// scripts and desktop tools. React Native apps use the adapter in
// reactNative.ts instead.
import { createCipheriv, createDecipheriv, pbkdf2, randomBytes } from "node:crypto";
import { access, readFile, rename, writeFile } from "node:fs/promises";
import { ITERATIONS, type PlatformAdapter } from "./index.js";

export const nodeAdapter: PlatformAdapter = {
  crypto: {
    randomBytes: (length) => new Uint8Array(randomBytes(length)),
    deriveKey: (passphrase, salt) =>
      new Promise((resolve, reject) => {
        pbkdf2(passphrase, salt, ITERATIONS, 32, "sha256", (err, key) =>
          err ? reject(err) : resolve(new Uint8Array(key)),
        );
      }),
    encryptGcm: async (key, nonce, aad, plaintext) => {
      const cipher = createCipheriv("aes-256-gcm", key, nonce);
      cipher.setAAD(aad);
      const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      return new Uint8Array(Buffer.concat([body, cipher.getAuthTag()]));
    },
    decryptGcm: async (key, nonce, aad, ciphertextWithTag) => {
      const body = ciphertextWithTag.slice(0, -16);
      const tag = ciphertextWithTag.slice(-16);
      const decipher = createDecipheriv("aes-256-gcm", key, nonce);
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      return new Uint8Array(Buffer.concat([decipher.update(body), decipher.final()]));
    },
  },
  files: {
    exists: async (path) => {
      try {
        await access(path);
        return true;
      } catch {
        return false;
      }
    },
    readText: (path) => readFile(path, "utf8"),
    writeText: async (path, text) => {
      const tmp = `${path}.tmp.${randomBytes(8).toString("hex")}`;
      await writeFile(tmp, text, { mode: 0o600 });
      await rename(tmp, path);
    },
  },
};
