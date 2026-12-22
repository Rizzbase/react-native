// React Native platform adapter.
//
// Plain truth first: this adapter needs native modules, so it needs
// a development build or a bare React Native app. It does not run
// in Expo Go, because Expo Go cannot load custom native code.
//
// It expects two peer packages in the app:
//   react-native-quick-crypto  for PBKDF2, AES 256 GCM and random bytes
//   react-native-fs            for file storage in the app sandbox
//
// Device proof: on 22 December 2026 a development build carrying
// the static import patch in this file passed all 8 proof steps on
// a real Android device (Android version 37), including restart
// persistence, wrong passphrase rejection, tamper rejection and no
// plaintext in the sealed file. The published 0.1.0 package does
// not carry this patch and its tarball shipped without dist, so
// use the 0.1.1 patch release once it is published. iOS proof
// remains open.
import { ITERATIONS, type PlatformAdapter } from "./index.js";
// Static imports are required: Metro cannot bundle a dynamic
// require with a variable name, which is why 0.1.0 could never
// load its peers in a real app.
import QuickCryptoModule from "react-native-quick-crypto";
import RNFSModule from "react-native-fs";

// Minimal shapes of the peer packages, declared locally so this
// package typechecks without installing native dependencies.
interface QuickCrypto {
  randomBytes(length: number): Uint8Array;
  pbkdf2(
    passphrase: string,
    salt: Uint8Array,
    iterations: number,
    keyLength: number,
    digest: string,
    callback: (err: Error | null, key: Uint8Array) => void,
  ): void;
  createCipheriv(algorithm: string, key: Uint8Array, nonce: Uint8Array): Cipher;
  createDecipheriv(algorithm: string, key: Uint8Array, nonce: Uint8Array): Cipher;
}
interface Cipher {
  setAAD(aad: Uint8Array): void;
  setAuthTag(tag: Uint8Array): void;
  update(data: Uint8Array): Uint8Array;
  final(): Uint8Array;
  getAuthTag(): Uint8Array;
}
interface RNFS {
  DocumentDirectoryPath: string;
  exists(path: string): Promise<boolean>;
  readFile(path: string, encoding: string): Promise<string>;
  writeFile(path: string, text: string, encoding: string): Promise<void>;
  moveFile(from: string, to: string): Promise<void>;
  unlink(path: string): Promise<void>;
}

function load<T>(name: string): T {
  const mod: unknown =
    name === "react-native-quick-crypto"
      ? QuickCryptoModule
      : name === "react-native-fs"
        ? RNFSModule
        : undefined;
  if (!mod) {
    throw new Error(
      `Rizzbase React Native adapter needs the peer package ${name}. ` +
        "Install it in the app and use a development build, not Expo Go.",
    );
  }
  return ((mod as { default?: unknown }).default ?? mod) as T;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** Build the React Native adapter. Call once and reuse it. */
export function reactNativeAdapter(): PlatformAdapter {
  const quickCrypto = load<QuickCrypto>("react-native-quick-crypto");
  const fs = load<RNFS>("react-native-fs");
  return {
    crypto: {
      randomBytes: (length) => new Uint8Array(quickCrypto.randomBytes(length)),
      deriveKey: (passphrase, salt) =>
        new Promise((resolve, reject) => {
          quickCrypto.pbkdf2(passphrase, salt, ITERATIONS, 32, "sha256", (err, key) =>
            err ? reject(err) : resolve(new Uint8Array(key)),
          );
        }),
      encryptGcm: async (key, nonce, aad, plaintext) => {
        const cipher = quickCrypto.createCipheriv("aes-256-gcm", key, nonce);
        cipher.setAAD(aad);
        const body = concat([cipher.update(plaintext), cipher.final()]);
        return concat([body, cipher.getAuthTag()]);
      },
      decryptGcm: async (key, nonce, aad, ciphertextWithTag) => {
        const decipher = quickCrypto.createDecipheriv("aes-256-gcm", key, nonce);
        decipher.setAAD(aad);
        decipher.setAuthTag(ciphertextWithTag.slice(-16));
        return concat([decipher.update(ciphertextWithTag.slice(0, -16)), decipher.final()]);
      },
    },
    files: {
      exists: (path) => fs.exists(path),
      readText: (path) => fs.readFile(path, "utf8"),
      writeText: async (path, text) => {
        const tmp = `${path}.tmp`;
        await fs.writeFile(tmp, text, "utf8");
        try {
          await fs.moveFile(tmp, path);
        } catch {
          // Some Android filesystems refuse to move over an existing
          // file. Fall back to a direct write, then clean the temp.
          await fs.writeFile(path, text, "utf8");
          await fs.unlink(tmp).catch(() => undefined);
        }
      },
    },
  };
}

/** App sandbox directory for project files, from react-native-fs. */
export function documentDirectory(): string {
  return load<RNFS>("react-native-fs").DocumentDirectoryPath;
}
