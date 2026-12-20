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
// This file is scaffolded cleanly against those package shapes and
// typechecks here, but it has not run on a device yet. Android
// device proof and iOS proof remain open until Paul approves that
// testing round.
import { ITERATIONS, type PlatformAdapter } from "./index.js";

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
  try {
    // Dynamic require keeps the core free of native imports.
    return require(name) as T;
  } catch {
    throw new Error(
      `Rizzbase React Native adapter needs the peer package ${name}. ` +
        "Install it in the app and use a development build, not Expo Go.",
    );
  }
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
