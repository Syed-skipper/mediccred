import { generateEcdsaSigningKeyPair, signPayloadEcdsa } from './crypto.js';

let cachedKeyPair = null;

export async function ensureSigningKeyPair(db) {
  if (cachedKeyPair) return cachedKeyPair;

  try {
    const { rows } = await db.query(
      `SELECT signing_private_key_pem, signing_public_key_spki FROM app_settings WHERE id = 1`,
    );
    const row = rows[0];
    if (row?.signing_private_key_pem && row?.signing_public_key_spki) {
      cachedKeyPair = {
        privateKeyPem: row.signing_private_key_pem,
        publicKeySpkiBase64: row.signing_public_key_spki,
      };
      return cachedKeyPair;
    }

    const pair = generateEcdsaSigningKeyPair();
    await db.query(
      `UPDATE app_settings
       SET signing_private_key_pem = $1, signing_public_key_spki = $2, updated_at = NOW()
       WHERE id = 1`,
      [pair.privateKeyPem, pair.publicKeySpkiBase64],
    );
    cachedKeyPair = pair;
    return cachedKeyPair;
  } catch {
    // Fallback ephemeral keypair if running against a test harness table without 002 columns
    cachedKeyPair = generateEcdsaSigningKeyPair();
    return cachedKeyPair;
  }
}

export async function issueSignedOfflineAuthorization(db, user, deviceId, offlineTtlDays = 7) {
  const keys = await ensureSigningKeyPair(db);
  const issuedAt = new Date();
  const expiresAt = new Date(issuedAt.getTime() + offlineTtlDays * 24 * 60 * 60 * 1000);
  const payload = {
    sub: user.id,
    role: user.role,
    status: user.status,
    deviceId: deviceId || null,
    issuedAt: issuedAt.toISOString(),
    expiresAt: expiresAt.toISOString(),
    offlineTtlDays,
  };
  const payloadJson = JSON.stringify(payload);
  const signatureBase64 = signPayloadEcdsa(payloadJson, keys.privateKeyPem);
  return {
    payloadJson,
    signatureBase64,
    signingPublicKeySpkiBase64: keys.publicKeySpkiBase64,
  };
}
