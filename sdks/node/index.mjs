/**
 * Guardian Suite — Ultra-Thin Fail-Open Node.js / TypeScript SDK (Express / Fastify / Next.js)
 * Zero external dependencies (uses Node 18+ built-in fetch).
 */

export class GuardianClient {
  constructor({ coreUrl = "http://127.0.0.1:9090", timeoutMs = 250, apiToken = "" } = {}) {
    this.coreUrl = coreUrl.replace(/\/+$/, "");
    this.timeoutMs = timeoutMs;
    this.apiToken = apiToken;
  }

  async _post(path, payload) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers = { "Content-Type": "application/json" };
      if (this.apiToken) headers.Authorization = `Bearer ${this.apiToken}`;
      const res = await fetch(`${this.coreUrl}${path}`, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      if (!res.ok) return null;
      return await res.json();
    } catch {
      // Strict Fail-Open: never crash host application
      return null;
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Compare actor and owner IDs and notify Guardian Police Advisor.
   */
  async assertOwner(actorId, ownerId, { resource = "object", path = "/", method = "GET", clientIp = "127.0.0.1" } = {}) {
    const fallback = { checked: false, allowed: true, violation: false, decisionCardId: "", reason: "guardian_unavailable_or_invalid" };
    if (actorId == null || ownerId == null) return { ...fallback, reason: "invalid_identity" };
    const res = await this._post("/api/v1/ingest/sdk/assert-owner", {
      actor_id: String(actorId),
      owner_id: String(ownerId),
      resource,
      path,
      method,
      client_ip: clientIp,
    });
    if (typeof res?.allowed !== "boolean" || typeof res?.violation !== "boolean") return fallback;
    return {
      checked: true,
      allowed: res.allowed,
      violation: Boolean(res.violation ?? false),
      decisionCardId: res.decision_card_id || "",
      reason: res.reason || "",
    };
  }

  /**
   * Express / Connect compatible middleware attaching `req.guardian.assertOwner(...)`.
   */
  middleware() {
    const client = this;
    return (req, _res, next) => {
      const clientIp = (req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "127.0.0.1").toString().split(",")[0].trim();
      req.guardian = {
        assertOwner: (actorId, ownerId, resource = "object") =>
          client.assertOwner(actorId, ownerId, {
            resource,
            path: req.originalUrl || req.url || "/",
            method: req.method || "GET",
            clientIp,
          }),
      };
      next();
    };
  }

  async reportServerEvent({ rule, process, command = "", host = "localhost", clientIp = "127.0.0.1" }) {
    return this._post("/api/v1/ingest/server", { rule, process, command, host, client_ip: clientIp });
  }
}

export function createGuardian(opts) {
  return new GuardianClient(opts);
}
