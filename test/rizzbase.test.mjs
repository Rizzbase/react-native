import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  AlreadyExists,
  AuthenticationFailed,
  InvalidArgument,
  NotFound,
  Rizzbase,
  _internal,
} from "../dist/index.js";
import { nodeAdapter } from "../dist/node.js";

const PASSPHRASE = "a strong passphrase";

async function withPath(fn) {
  const dir = await mkdtemp(join(tmpdir(), "rizzbase-rn-"));
  return fn(join(dir, "notes.rizz"));
}

test("brainrot round trip", () => {
  const data = new Uint8Array(256).map((_, i) => i);
  assert.deepEqual(_internal.decodeBrainrot(_internal.encodeBrainrot(data)), data);
});

test("format vector byte exact", async () => {
  // conformance/format-v1.json from the main repo. Same vector the
  // Rust and Ruby SDK tests cover, byte exact.
  const plaintext =
    '{"version":1,"name":"Format vector","createdAt":"2025-01-02T03:04:05Z","lobbies":{}}';
  const salt = new Uint8Array(16).map((_, i) => i);
  const nonce = new Uint8Array(12).map((_, i) => i + 16);
  const envelope = await _internal.sealWith(
    nodeAdapter.crypto,
    new TextEncoder().encode(plaintext),
    "format-conformance-only",
    salt,
    nonce,
  );
  const expected =
    "52495a5a01010000000102030405060708090a0b0c0d0e0f101112131415161718191a1b" +
    "e386cd7e89c42923bf7145dd602c6d45f4543919e95a142a2ba12a88ba2aa0cf74977e1" +
    "cd3b78decbcede9b0d8f84b62fcbdbfb4270ac015086bcb7cc18c85e98f03434ff7fef3" +
    "e27f390cdba17fb3626c92ccdf8111943ad683ad99b1fe14822db9345d";
  assert.equal(Buffer.from(envelope).toString("hex"), expected);
  const opened = await _internal.openEnvelope(
    nodeAdapter.crypto,
    envelope,
    "format-conformance-only",
  );
  assert.equal(new TextDecoder().decode(opened), plaintext);
});

test("create insert save reopen get list delete", async () => {
  await withPath(async (path) => {
    const db = await Rizzbase.create(path, {
      passphrase: PASSPHRASE,
      name: "Notes",
      adapter: nodeAdapter,
    });
    const lobby = await db.createLobby("general");
    await db.insert(lobby, "welcome", { message: "hello" });
    await db.insert(lobby, "count", 3);
    await db.save();

    const reopened = await Rizzbase.open(path, { passphrase: PASSPHRASE, adapter: nodeAdapter });
    assert.equal(reopened.projectName, "Notes");
    const lobbies = await reopened.listLobbies();
    assert.equal(lobbies.length, 1);
    assert.equal(lobbies[0].name, "general");
    assert.deepEqual((await reopened.get(lobby, "welcome")).data, { message: "hello" });
    assert.deepEqual(
      (await reopened.list(lobby)).map((d) => d.id),
      ["count", "welcome"],
    );

    await reopened.put(lobby, "count", 4);
    assert.equal((await reopened.get(lobby, "count")).data, 4);
    await reopened.delete(lobby, "count");
    await assert.rejects(reopened.get(lobby, "count"), NotFound);
    await reopened.deleteLobby(lobby);
    assert.equal((await reopened.listLobbies()).length, 0);
  });
});

test("duplicate insert and duplicate create rejected", async () => {
  await withPath(async (path) => {
    const db = await Rizzbase.create(path, {
      passphrase: PASSPHRASE,
      name: "Notes",
      adapter: nodeAdapter,
    });
    const lobby = await db.createLobby("general");
    await db.insert(lobby, "welcome", { message: "hello" });
    await assert.rejects(db.insert(lobby, "welcome", {}), AlreadyExists);
    await assert.rejects(
      Rizzbase.create(path, { passphrase: PASSPHRASE, name: "Notes", adapter: nodeAdapter }),
      AlreadyExists,
    );
  });
});

test("wrong passphrase rejected", async () => {
  await withPath(async (path) => {
    await Rizzbase.create(path, { passphrase: PASSPHRASE, name: "Notes", adapter: nodeAdapter });
    await assert.rejects(
      Rizzbase.open(path, { passphrase: "wrong passphrase", adapter: nodeAdapter }),
      AuthenticationFailed,
    );
  });
});

test("tamper detected", async () => {
  await withPath(async (path) => {
    const db = await Rizzbase.create(path, {
      passphrase: PASSPHRASE,
      name: "Notes",
      adapter: nodeAdapter,
    });
    const lobby = await db.createLobby("general");
    await db.insert(lobby, "welcome", { message: "hello" });
    await db.save();
    const words = (await readFile(path, "utf8")).split(/\s+/).filter(Boolean);
    words[words.length - 1] = words[words.length - 1] === "rizz" ? "bet" : "rizz";
    await writeFile(path, words.join(" ") + "\n");
    await assert.rejects(
      Rizzbase.open(path, { passphrase: PASSPHRASE, adapter: nodeAdapter }),
      AuthenticationFailed,
    );
  });
});

test("validation and missing file", async () => {
  await withPath(async (path) => {
    await assert.rejects(Rizzbase.open(path, { passphrase: PASSPHRASE, adapter: nodeAdapter }), NotFound);
    await assert.rejects(
      Rizzbase.create(path.replace(".rizz", ".txt"), {
        passphrase: PASSPHRASE,
        name: "Notes",
        adapter: nodeAdapter,
      }),
      InvalidArgument,
    );
    await assert.rejects(
      Rizzbase.create(path, { passphrase: "", name: "Notes", adapter: nodeAdapter }),
      InvalidArgument,
    );
  });
});

test("returned data is a copy", async () => {
  await withPath(async (path) => {
    const db = await Rizzbase.create(path, {
      passphrase: PASSPHRASE,
      name: "Notes",
      adapter: nodeAdapter,
    });
    const lobby = await db.createLobby("general");
    await db.insert(lobby, "welcome", { message: "hello" });
    (await db.get(lobby, "welcome")).data.message = "changed";
    assert.equal((await db.get(lobby, "welcome")).data.message, "hello");
  });
});

test("cross compatibility with Ruby SDK file", async () => {
  await withPath(async (path) => {
    const db = await Rizzbase.create(path, {
      passphrase: PASSPHRASE,
      name: "Key POS",
      adapter: nodeAdapter,
    });
    const lobby = await db.createLobby("sales");
    await db.insert(lobby, "sale-1", { total: 2500, currency: "TZS" });
    await db.save();

    // Ruby SDK opens the file this package wrote.
    const rubyLib = join(process.cwd(), "..", "rizzbase_ruby_sdk", "lib");
    const script = [
      `require "rizzbase"`,
      `db = Rizzbase.open(ARGV[0], passphrase: ARGV[1])`,
      `lobby = db.list_lobbies.first`,
      `puts db.project_name`,
      `puts lobby.name`,
      `puts db.get(lobby.id, "sale-1").data["total"]`,
    ].join("\n");
    let out;
    try {
      out = execFileSync("ruby", ["-I", rubyLib, "-e", script, path, PASSPHRASE], {
        encoding: "utf8",
      });
    } catch (e) {
      if (e.code === "ENOENT") return; // ruby absent, vector test still proves format
      throw e;
    }
    assert.deepEqual(out.trim().split("\n"), ["Key POS", "sales", "2500"]);
  });
});
