// Rizzbase for React Native. Simple version.
//
// One encrypted .rizz file on the device. No server, no account.
// Format V1 exactly as the Go engine and the Rust and Ruby SDKs:
// Brainrot text encoding of an AES 256 GCM envelope, PBKDF2 HMAC
// SHA256 with 600000 iterations, 36 byte header as additional data.
//
// The core is pure TypeScript. File storage and cryptography come
// through a platform adapter, so the same core runs in Node tests
// and in a React Native development build.

export class RizzbaseError extends Error {}
export class InvalidArgument extends RizzbaseError {}
export class NotFound extends RizzbaseError {}
export class AlreadyExists extends RizzbaseError {}
export class AuthenticationFailed extends RizzbaseError {}
export class InvalidFormat extends RizzbaseError {}
export class UnsupportedSync extends RizzbaseError {}

export type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue };

export interface Document<T extends JsonValue = JsonValue> {
  id: string;
  data: T;
}

export interface Lobby {
  id: string;
  name: string;
  createdAt: string;
  yaps: Record<string, JsonValue>;
}

/** Cryptography the core needs from the platform. */
export interface CryptoAdapter {
  randomBytes(length: number): Promise<Uint8Array> | Uint8Array;
  /** PBKDF2 HMAC SHA256, 600000 iterations, 32 byte key. */
  deriveKey(passphrase: string, salt: Uint8Array): Promise<Uint8Array>;
  /** AES 256 GCM encrypt. Returns ciphertext with the 16 byte tag appended. */
  encryptGcm(
    key: Uint8Array,
    nonce: Uint8Array,
    aad: Uint8Array,
    plaintext: Uint8Array,
  ): Promise<Uint8Array>;
  /** AES 256 GCM decrypt of ciphertext with the 16 byte tag appended. */
  decryptGcm(
    key: Uint8Array,
    nonce: Uint8Array,
    aad: Uint8Array,
    ciphertextWithTag: Uint8Array,
  ): Promise<Uint8Array>;
}

/** File storage the core needs from the platform. Text in, text out. */
export interface FileAdapter {
  exists(path: string): Promise<boolean>;
  readText(path: string): Promise<string>;
  /** Write text, replacing any existing file. Atomic where the platform allows. */
  writeText(path: string, text: string): Promise<void>;
}

export interface PlatformAdapter {
  crypto: CryptoAdapter;
  files: FileAdapter;
}

export interface CreateOptions {
  passphrase: string;
  name: string;
  adapter: PlatformAdapter;
}

export interface OpenOptions {
  passphrase: string;
  adapter: PlatformAdapter;
}

const WORDS = [
  "rizz", "skibidi", "gyatt", "sigma", "ohio", "aura", "delulu", "bussin",
  "yeet", "sus", "based", "slay", "drip", "mewing", "goated", "bet",
];
const HEADER_SIZE = 36;
export const ITERATIONS = 600000;
export const MAX_FILE_SIZE = 64 << 20;
const PROJECT_FIELDS = ["version", "projectId", "name", "createdAt", "lobbies", "events", "sync"];

interface Project {
  version: 1;
  name: string;
  createdAt: string;
  lobbies: Record<string, Lobby>;
  [key: string]: unknown;
}

function checkPathPass(path: string, passphrase: string): void {
  if (!path.endsWith(".rizz")) throw new InvalidArgument("project path must end in .rizz");
  if (!passphrase) throw new InvalidArgument("passphrase must not be empty");
}

function encodeBrainrot(data: Uint8Array): string {
  const words: string[] = new Array(data.length * 2);
  for (let i = 0; i < data.length; i++) {
    words[i * 2] = WORDS[data[i] >> 4];
    words[i * 2 + 1] = WORDS[data[i] & 0x0f];
  }
  return words.join(" ") + "\n";
}

function decodeBrainrot(text: string): Uint8Array {
  const tokens = text.split(/\s+/).filter(Boolean);
  if (tokens.length % 2 !== 0) throw new InvalidFormat("expected pairs of words");
  const bytes = new Uint8Array(tokens.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    const hi = WORDS.indexOf(tokens[i * 2]);
    const lo = WORDS.indexOf(tokens[i * 2 + 1]);
    if (hi < 0) throw new InvalidFormat(`invalid word at token ${i * 2}`);
    if (lo < 0) throw new InvalidFormat(`invalid word at token ${i * 2 + 1}`);
    bytes[i] = (hi << 4) | lo;
  }
  return bytes;
}

async function sealWith(
  crypto: CryptoAdapter,
  plaintext: Uint8Array,
  passphrase: string,
  salt: Uint8Array,
  nonce: Uint8Array,
): Promise<Uint8Array> {
  const header = new Uint8Array(HEADER_SIZE);
  header.set([0x52, 0x49, 0x5a, 0x5a, 1, 1, 0, 0], 0); // RIZZ, version 1, kdf 1
  header.set(salt, 8);
  header.set(nonce, 24);
  const key = await crypto.deriveKey(passphrase, salt);
  const sealed = await crypto.encryptGcm(key, nonce, header, plaintext);
  const out = new Uint8Array(header.length + sealed.length);
  out.set(header, 0);
  out.set(sealed, header.length);
  return out;
}

async function seal(
  crypto: CryptoAdapter,
  plaintext: Uint8Array,
  passphrase: string,
): Promise<Uint8Array> {
  const salt = await crypto.randomBytes(16);
  const nonce = await crypto.randomBytes(12);
  return sealWith(crypto, plaintext, passphrase, salt, nonce);
}

async function openEnvelope(
  crypto: CryptoAdapter,
  envelope: Uint8Array,
  passphrase: string,
): Promise<Uint8Array> {
  if (envelope.length < HEADER_SIZE + 16) throw new InvalidFormat("file is truncated");
  if (String.fromCharCode(...envelope.slice(0, 4)) !== "RIZZ") {
    throw new InvalidFormat("missing RIZZ header");
  }
  if (envelope[4] !== 1) throw new InvalidFormat(`unsupported format version ${envelope[4]}`);
  if (envelope[5] !== 1) throw new InvalidFormat(`unsupported key derivation ${envelope[5]}`);
  if (envelope[6] !== 0 || envelope[7] !== 0) throw new InvalidFormat("reserved bytes are not zero");
  const header = envelope.slice(0, HEADER_SIZE);
  const salt = header.slice(8, 24);
  const nonce = header.slice(24, 36);
  const body = envelope.slice(HEADER_SIZE);
  const key = await crypto.deriveKey(passphrase, salt);
  try {
    return await crypto.decryptGcm(key, nonce, header, body);
  } catch {
    throw new AuthenticationFailed("authentication failed: wrong passphrase or damaged file");
  }
}

function parseProject(plaintext: string): Project {
  let project: Record<string, unknown>;
  try {
    project = JSON.parse(plaintext);
  } catch (e) {
    throw new InvalidFormat(`project document is not valid JSON: ${(e as Error).message}`);
  }
  if (typeof project !== "object" || project === null || Array.isArray(project)) {
    throw new InvalidFormat("project document is not an object");
  }
  for (const key of Object.keys(project)) {
    if (!PROJECT_FIELDS.includes(key)) throw new InvalidFormat(`unknown field ${key}`);
  }
  if (project.sync != null) {
    throw new UnsupportedSync("project contains a sync extension, which this simple SDK does not support");
  }
  if (project.version !== 1) throw new InvalidFormat("unsupported project version");
  if (typeof project.name !== "string") throw new InvalidFormat("project name must be a string");
  if (typeof project.createdAt !== "string") throw new InvalidFormat("project createdAt must be a string");
  if (project.lobbies == null) project.lobbies = {};
  if (typeof project.lobbies !== "object" || Array.isArray(project.lobbies)) {
    throw new InvalidFormat("lobbies must be an object");
  }
  const lobbies = project.lobbies as Record<string, Record<string, unknown>>;
  for (const [lid, lobby] of Object.entries(lobbies)) {
    if (typeof lobby !== "object" || lobby === null || Array.isArray(lobby)) {
      throw new InvalidFormat("lobby must be an object");
    }
    for (const k of Object.keys(lobby)) {
      if (!["id", "name", "createdAt", "yaps"].includes(k)) {
        throw new InvalidFormat(`unknown lobby field ${k}`);
      }
    }
    if (lobby.id !== lid) throw new InvalidFormat("lobby id mismatch");
    if (typeof lobby.name !== "string") throw new InvalidFormat("lobby name must be a string");
    if (typeof lobby.createdAt !== "string") throw new InvalidFormat("lobby createdAt must be a string");
    if (lobby.yaps == null) lobby.yaps = {};
    if (typeof lobby.yaps !== "object" || Array.isArray(lobby.yaps)) {
      throw new InvalidFormat("lobby yaps must be an object");
    }
  }
  return project as unknown as Project;
}

function jsonCopy<T>(data: T): T {
  try {
    const text = JSON.stringify(data);
    if (text === undefined) throw new Error("not a JSON value");
    return JSON.parse(text) as T;
  } catch (e) {
    throw new InvalidArgument(`document data must be a JSON value: ${(e as Error).message}`);
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** One open project file. Changes live in memory until you call save. */
export class Database {
  private constructor(
    private readonly path: string,
    private readonly passphrase: string,
    private readonly adapter: PlatformAdapter,
    private readonly project: Project,
  ) {}

  /** Create a new project file. Fails if the file already exists. */
  static async create(path: string, options: CreateOptions): Promise<Database> {
    checkPathPass(path, options.passphrase);
    if (!options.name.trim() || options.name.length > 256) {
      throw new InvalidArgument("invalid project name");
    }
    if (await options.adapter.files.exists(path)) throw new AlreadyExists(path);
    const db = new Database(path, options.passphrase, options.adapter, {
      version: 1,
      name: options.name,
      createdAt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      lobbies: {},
    });
    await db.save();
    return db;
  }

  /** Open an existing project file. */
  static async open(path: string, options: OpenOptions): Promise<Database> {
    checkPathPass(path, options.passphrase);
    if (!(await options.adapter.files.exists(path))) {
      throw new NotFound(`file not found: ${path}`);
    }
    const text = await options.adapter.files.readText(path);
    if (encoder.encode(text).length > MAX_FILE_SIZE) {
      throw new InvalidFormat("file exceeds 64 MiB limit");
    }
    const envelope = decodeBrainrot(text);
    const plaintext = await openEnvelope(options.adapter.crypto, envelope, options.passphrase);
    const project = parseProject(decoder.decode(plaintext));
    return new Database(path, options.passphrase, options.adapter, project);
  }

  get projectName(): string {
    return this.project.name;
  }

  /** Write the project back to storage. */
  async save(): Promise<this> {
    const plaintext = encoder.encode(JSON.stringify(this.project));
    const envelope = await seal(this.adapter.crypto, plaintext, this.passphrase);
    const text = encodeBrainrot(envelope);
    if (encoder.encode(text).length > MAX_FILE_SIZE) {
      throw new InvalidFormat("file exceeds 64 MiB limit");
    }
    await this.adapter.files.writeText(this.path, text);
    return this;
  }

  /** Create a lobby, a named collection. Returns its id. */
  async createLobby(name: string): Promise<string> {
    if (!name.trim() || name.length > 256) throw new InvalidArgument("invalid lobby name");
    let id = "";
    do {
      const raw = await this.adapter.crypto.randomBytes(8);
      id = Array.from(raw, (b) => b.toString(16).padStart(2, "0")).join("");
    } while (Object.prototype.hasOwnProperty.call(this.project.lobbies, id));
    this.project.lobbies[id] = {
      id,
      name,
      createdAt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      yaps: {},
    };
    return id;
  }

  async listLobbies(): Promise<Lobby[]> {
    return Object.values(this.project.lobbies).map((l) => jsonCopy(l));
  }

  async deleteLobby(lobbyId: string): Promise<this> {
    if (!Object.prototype.hasOwnProperty.call(this.project.lobbies, lobbyId))
      throw new NotFound(`lobby ${lobbyId}`);
    delete this.project.lobbies[lobbyId];
    return this;
  }

  /** Insert a document. Fails if the id already exists in the lobby. */
  async insert(lobbyId: string, id: string, data: JsonValue): Promise<this> {
    this.checkId(id);
    const lobby = this.fetchLobby(lobbyId);
    if (Object.prototype.hasOwnProperty.call(lobby.yaps, id))
      throw new AlreadyExists(`document ${id}`);
    lobby.yaps[id] = jsonCopy(data);
    return this;
  }

  /** Insert or replace a document. */
  async put(lobbyId: string, id: string, data: JsonValue): Promise<this> {
    this.checkId(id);
    this.fetchLobby(lobbyId).yaps[id] = jsonCopy(data);
    return this;
  }

  async get<T extends JsonValue = JsonValue>(lobbyId: string, id: string): Promise<Document<T>> {
    const yaps = this.fetchLobby(lobbyId).yaps;
    if (!Object.prototype.hasOwnProperty.call(yaps, id)) throw new NotFound(`document ${id}`);
    return { id, data: jsonCopy(yaps[id]) as T };
  }

  /** List every document in a lobby, ordered by id. */
  async list(lobbyId: string): Promise<Document[]> {
    const yaps = this.fetchLobby(lobbyId).yaps;
    return Object.keys(yaps)
      .sort()
      .map((id) => ({ id, data: jsonCopy(yaps[id]) }));
  }

  async delete(lobbyId: string, id: string): Promise<this> {
    const yaps = this.fetchLobby(lobbyId).yaps;
    if (!Object.prototype.hasOwnProperty.call(yaps, id)) throw new NotFound(`document ${id}`);
    delete yaps[id];
    return this;
  }

  private fetchLobby(lobbyId: string): Lobby {
    const lobby = Object.prototype.hasOwnProperty.call(this.project.lobbies, lobbyId)
      ? this.project.lobbies[lobbyId]
      : undefined;
    if (!lobby) throw new NotFound(`lobby ${lobbyId}`);
    if (!lobby.yaps) lobby.yaps = {};
    return lobby;
  }

  private checkId(id: string): void {
    if (!id.trim() || id.length > 128) throw new InvalidArgument("invalid document id");
    // Reserved keys would reach Object.prototype instead of storage.
    if (id === "__proto__" || id === "constructor" || id === "prototype")
      throw new InvalidArgument("invalid document id");
  }
}

export const Rizzbase = {
  create: Database.create,
  open: Database.open,
};

// Internal hooks for conformance tests only. Not part of the public API.
export const _internal = { encodeBrainrot, decodeBrainrot, sealWith, openEnvelope, parseProject };
