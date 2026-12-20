// Key POS style example. Offline sales records in one sealed file.
// Runs inside a React Native development build, not Expo Go.
import { Rizzbase } from "rizzbase-react-native";
import { documentDirectory, reactNativeAdapter } from "rizzbase-react-native/react-native";

export async function recordSaleOffline(userPassphrase: string) {
  const adapter = reactNativeAdapter();
  const path = `${documentDirectory()}/keypos.rizz`;

  let db;
  try {
    db = await Rizzbase.open(path, { passphrase: userPassphrase, adapter });
  } catch {
    db = await Rizzbase.create(path, { passphrase: userPassphrase, name: "Key POS", adapter });
    await db.createLobby("sales");
    await db.createLobby("stock");
    await db.save();
  }

  const lobbies = await db.listLobbies();
  const sales = lobbies.find((lobby) => lobby.name === "sales");
  if (!sales) throw new Error("sales lobby missing");

  const saleId = `sale-${Date.now()}`;
  await db.insert(sales.id, saleId, {
    total: 2500,
    currency: "TZS",
    items: [{ name: "Rice 5kg", qty: 1 }],
    soldAt: new Date().toISOString(),
    synced: false,
  });
  await db.save();
  return saleId;
}

export async function listSales(userPassphrase: string) {
  const adapter = reactNativeAdapter();
  const path = `${documentDirectory()}/keypos.rizz`;
  const db = await Rizzbase.open(path, { passphrase: userPassphrase, adapter });
  const lobbies = await db.listLobbies();
  const sales = lobbies.find((lobby) => lobby.name === "sales");
  if (!sales) return [];
  return db.list(sales.id);
}
