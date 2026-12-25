import assert from "node:assert/strict";
import { GuardianClient } from "../sdks/node/index.mjs";

const client = new GuardianClient();
for (const [status, body, checked, allowed] of [
  [200, { allowed: true, violation: false }, true, true],
  [200, { allowed: false, violation: true }, true, false],
  [200, { allowed: "false" }, false, true],
  [401, { error: "unauthorized" }, false, true],
]) {
  globalThis.fetch = async () => new Response(JSON.stringify(body), { status });
  const result = await client.assertOwner("alice", "bob");
  assert.equal(result.checked, checked);
  assert.equal(result.allowed, allowed);
}
