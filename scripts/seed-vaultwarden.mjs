// Seeds two accounts (PBKDF2 and Argon2id) on a local Vaultwarden with the extension's client-side crypto and
// prints them as JSON. Usage: node scripts/seed-vaultwarden.mjs <OmniVault checkout> http://127.0.0.1:8811
import { pathToFileURL } from 'node:url';
const [repo, origin] = process.argv.slice(2);
const { grantEmergencyAccess, seedVaultwarden } = await import(pathToFileURL(`${repo}/test/vaultwarden-seed.mjs`).href);
const strip = ({ email, password, kdf }) => ({ email, password, kdf });
const pbkdf2 = await seedVaultwarden(origin);
const argon = await seedVaultwarden(origin, { kdf: { kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 }, withOrg: false });
const twofactor = await seedVaultwarden(origin, { withOrg: false });
const securitykey = await seedVaultwarden(origin, { withOrg: false });
const contact = await seedVaultwarden(origin, { withOrg: false });
await grantEmergencyAccess(argon, contact); // the contact may ask for access to the second account
console.log(JSON.stringify({ origin, pbkdf2: strip(pbkdf2), argon2id: strip(argon), twofactor: strip(twofactor), securitykey: strip(securitykey), contact: strip(contact) }));
