// Identity provider and account for the SSO test: runs a minimal OpenID provider on port 8819 for a Vaultwarden that was
// started with SSO, seeds an account and writes it to a file; keeps running until it is stopped.
// Usage: node scripts/sso-server.mjs <OmniVault checkout> http://localhost:8814 <file>
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

const [repo, origin, file] = process.argv.slice(2);
const load = (f) => import(pathToFileURL(`${repo}/test/${f}`).href);
const { startOidc } = await load('fake-oidc.mjs');
const { seedVaultwarden } = await load('vaultwarden-seed.mjs');
const oidc = await startOidc({ port: 8819 });
const { email, password } = await seedVaultwarden(origin);
oidc.state.email = email;
fs.writeFileSync(file, JSON.stringify({ origin, email, password }));
