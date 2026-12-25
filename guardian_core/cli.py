"""CLI entrypoint for Guardian Suite (`serve`, `compile`, `verify`, `status`, `autobot`, `doctor`)."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
import urllib.parse
import urllib.request

from .server import GuardianRuntime


def _auth_headers(token: str = "") -> dict:
    hdrs: dict = {}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    return hdrs


def _post_json(url: str, payload: dict, token: str = "", timeout: int = 10) -> dict:
    data = json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json", **_auth_headers(token)}
    req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get_json(url: str, token: str = "") -> dict:
    req = urllib.request.Request(url, headers=_auth_headers(token), method="GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="guardian",
        description="Guardian Suite — Language-Agnostic 4-in-1 Shield, Sparring Partner, Police Advisor & Autobot Brain",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run Guardian Shield Proxy + Police Control Dashboard")
    p_serve.add_argument("--upstream", default=os.environ.get("GUARDIAN_UPSTREAM", "http://127.0.0.1:3000"))
    p_serve.add_argument("--shield-host", default=os.environ.get("GUARDIAN_SHIELD_HOST", "127.0.0.1"))
    p_serve.add_argument("--shield-port", type=int, default=int(os.environ.get("GUARDIAN_SHIELD_PORT", "8080")))
    p_serve.add_argument("--control-host", default=os.environ.get("GUARDIAN_CONTROL_HOST", "127.0.0.1"))
    p_serve.add_argument("--control-port", type=int, default=int(os.environ.get("GUARDIAN_CONTROL_PORT", "9090")))
    p_serve.add_argument("--policy", default=os.environ.get("GUARDIAN_POLICY_PATH", "./policy.json"))
    p_serve.add_argument("--mode", choices=["guard", "sparring"], default=os.environ.get("GUARDIAN_MODE", "guard"))
    p_serve.add_argument("--autonomy", choices=["advisory", "guarded", "active_police"], default=os.environ.get("GUARDIAN_AUTONOMY", "guarded"))
    p_serve.add_argument("--llm-provider", default=os.environ.get("GUARDIAN_LLM_PROVIDER", ""), help="LLM provider: openai_compatible (Ollama/vLLM/OpenAI) | gemini | offline_statistical")
    p_serve.add_argument("--llm-url", default=os.environ.get("GUARDIAN_LLM_URL", ""), help="OpenAI-compatible chat completions URL (e.g. http://127.0.0.1:11434/v1/chat/completions)")
    p_serve.add_argument("--llm-model", default=os.environ.get("GUARDIAN_LLM_MODEL", ""), help="LLM model name (e.g. llama3.1, gemini-2.5-flash)")
    p_serve.add_argument("--llm-models", help="Comma-separated list of additional models available to the dashboard")
    p_serve.add_argument("--ai-workers", type=int, choices=range(1, 9), help="Background analysis workers (1-8)")
    p_serve.add_argument("--llm-timeout", type=float, help="Per-call timeout in seconds (default 12, max 60)")
    p_serve.add_argument("--autobot-shadow", action="store_true", help="Deploy newly learned Autobot AI rules in Shadow/Monitor mode first")
    p_serve.add_argument("--trusted-proxies", default=None, help="Comma-separated trusted proxy IPs/CIDRs allowed to set X-Forwarded-For & X-Guardian-Actor (default: 127.0.0.1,::1; pass '' to trust none)")
    p_serve.add_argument("--max-body-bytes", type=int, default=None, help="Max allowed HTTP request body size in bytes (default: 1048576 = 1 MiB)")
    p_serve.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""), help="Protect Dashboard & Control API (:9090) with Bearer / Basic Auth token")

    p_compile = sub.add_parser("compile", help="Compile recorded sparring session into Learned Immunity Policy")
    p_compile.add_argument("--control", default="http://127.0.0.1:9090")
    p_compile.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""))
    p_compile.add_argument("--stay-sparring", action="store_true")

    p_verify = sub.add_parser("verify", help="Check which replay requests match the expected Shield rule")
    p_verify.add_argument("--control", default="http://127.0.0.1:9090")
    p_verify.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""))

    p_status = sub.add_parser("status", help="Inspect Guardian runtime status & active policy")
    p_status.add_argument("--control", default="http://127.0.0.1:9090")
    p_status.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""))

    p_autobot = sub.add_parser("autobot", help="Inspect Autobot AI Brain learned baselines & insights")
    p_autobot.add_argument("--control", default="http://127.0.0.1:9090")
    p_autobot.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""))

    p_sensor = sub.add_parser("sensor", help="Read authorized network metadata from stdin as JSON Lines")
    p_sensor.add_argument("--control", default="http://127.0.0.1:9090")
    p_autobot.add_argument("--test", action="store_true", help="Check engine with synthetic data")
    p_doc = sub.add_parser(
        "doctor",
        help="Verify real upstream connectivity, Guardian health, and production hardening settings",
    )
    p_doc.add_argument("--control", default="http://127.0.0.1:9090", help="Guardian Control Plane URL")
    p_doc.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""), help="Control API token if auth is enabled")
    p_doc.add_argument("--upstream", default="", help="Optional override URL of your real upstream app to probe directly")

    args = parser.parse_args(argv)

    if args.command == "serve":
        tp_list = None
        if args.trusted_proxies is not None:
            tp_list = [p.strip() for p in args.trusted_proxies.split(",") if p.strip()]
        try:
            rt = GuardianRuntime(
                upstream_url=args.upstream,
                policy_path=args.policy,
                shield_host=args.shield_host,
                shield_port=args.shield_port,
                control_host=args.control_host,
                control_port=args.control_port,
                mode=args.mode,
                autonomy=args.autonomy,
                llm_provider=args.llm_provider or None,
                llm_url=args.llm_url or None,
                llm_model=args.llm_model or None,
                llm_models=args.llm_models.split(",") if args.llm_models is not None else None,
                ai_workers=args.ai_workers,
                llm_timeout=args.llm_timeout,
                autobot_shadow_mode=True if args.autobot_shadow else None,
                trusted_proxies=tp_list,
                max_body_bytes=args.max_body_bytes,
                control_token=args.control_token or None,
            )
        except ValueError as exc:
            p_serve.error(str(exc))
        try:
            sp, cp = rt.start(blocking=False)
        except OSError as exc:
            print(f"Guardian failed to start ({exc}). Check Shield {args.shield_host}:{args.shield_port} "
                  f"and Control {args.control_host}:{args.control_port}.", file=sys.stderr)
            return 1
        print(f"🛡️  Guardian Suite + 🤖 Autobot AI Brain running!")
        print(f"   ├─ Shield Proxy  : http://{args.shield_host}:{sp}  -->  {args.upstream}")
        print(f"   ├─ Dashboard/API : http://{args.control_host}:{cp} (auth={'ON' if rt.control_token else 'OFF'})")
        print(f"   ├─ Mode / Auto   : {rt.policy.mode.upper()} / {rt.policy.autonomy.upper()}")
        print(f"   ├─ Autobot Brain : {rt.autobot.engine_label()} (shadow={rt.policy.autobot_shadow_mode}, labyrinth={rt.policy.autobot_decoy_labyrinth})")
        print(f"   ├─ Hardening     : trusted_proxies={rt.policy.trusted_proxies}, max_body={rt.policy.max_body_bytes}B")
        print(f"   └─ Policy File   : {args.policy}")
        try:
            for t in rt._threads:
                t.join()
        except KeyboardInterrupt:
            print("\nStopping Guardian Suite...")
            rt.stop()
        return 0

    if args.command == "compile":
        res = _post_json(f"{args.control}/api/v1/sparring/compile", {"switch_to_guard": not args.stay_sparring}, token=args.control_token)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "verify":
        res = _post_json(f"{args.control}/api/v1/sparring/verify", {}, token=args.control_token)
        print(json.dumps(res, indent=2))
        return 0 if res.get("all_protected") else 1

    if args.command == "status":
        res = _get_json(f"{args.control}/api/v1/status", token=args.control_token)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "sensor":
        token = os.getenv("GUARDIAN_SENSOR_TOKEN", "").strip()
        if not token:
            p_sensor.error("Set GUARDIAN_SENSOR_TOKEN")
        endpoint = urllib.parse.urlsplit(args.control)
        if endpoint.scheme != "https" and not (endpoint.scheme == "http" and endpoint.hostname in ("127.0.0.1", "localhost", "::1")):
            p_sensor.error("Use HTTPS for remote sensors")
        failed = False
        for index, line in enumerate(sys.stdin, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                if not isinstance(row, dict) or len(line) > 4096:
                    raise ValueError("Invalid record")
                res = _post_json(args.control.rstrip("/") + "/api/v1/ingest/network", row, token)
                print(json.dumps(res), flush=True)
            except (OSError, ValueError, http.client.HTTPException) as exc:
                print(f"Sensor record {index} failed ({type(exc).__name__})", file=sys.stderr)
                failed = True
        return int(failed)

    if args.command == "autobot" and args.test:
        res = _post_json(f"{args.control}/api/v1/autobot/test", {}, args.control_token, timeout=65)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if args.command == "autobot":
        res = _get_json(f"{args.control}/api/v1/autobot/status", token=args.control_token)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "doctor":
        checks: list[tuple[str, bool, str]] = []
        status_data: dict = {}

        # 1. Check Guardian Control Plane connectivity & auth
        try:
            status_data = _get_json(f"{args.control}/api/v1/status", token=args.control_token)
            if (not isinstance(status_data, dict) or not isinstance(status_data.get("upstream"), str)
                    or not isinstance(status_data.get("shield_stats"), dict)
                    or not isinstance(status_data.get("hardening"), dict)
                    or not isinstance(status_data.get("autobot"), dict)):
                status_data = {}
                raise ValueError("Invalid Guardian status response")
            checks.append(("Control Plane API", True, f"Reachable at {args.control}"))
        except Exception as exc:
            checks.append(("Control Plane API", False, f"Failed to query {args.control}/api/v1/status ({exc})"))

        # 2. Check upstream app reachability
        upstream_url = args.upstream or status_data.get("upstream", "")
        if upstream_url:
            try:
                parsed = urllib.parse.urlsplit(upstream_url)
                if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
                    raise ValueError("Expected an HTTP(S) URL with a host and no credentials")
                target = parsed.path or "/"
                if parsed.query:
                    target += "?" + parsed.query
                conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
                conn = conn_cls(parsed.hostname, parsed.port, timeout=4)
                try:
                    conn.request("GET", target)
                    with conn.getresponse() as resp:
                        ok = 200 <= resp.status < 400
                        detail = f"{parsed.netloc}{parsed.path or '/'} responded HTTP {resp.status}"
                        if not ok:
                            detail += " — check the app or pass --upstream with a health endpoint"
                        checks.append(("Upstream Application", ok, detail))
                finally:
                    conn.close()
            except (OSError, ValueError, http.client.HTTPException) as exc:
                checks.append(("Upstream Application", False, f"Upstream probe failed ({exc})"))
        else:
            checks.append(("Upstream Application", False, "No upstream URL known (pass --upstream or start Guardian first)"))

        # 3. Check production hardening posture
        if status_data:
            hd = status_data.get("hardening", {})
            auth_on = bool(hd.get("control_auth_enabled"))
            checks.append(
                (
                    "Control Plane Auth",
                    auth_on,
                    "Enabled (Bearer/Basic Auth)" if auth_on else "DISABLED — set --control-token / GUARDIAN_CONTROL_TOKEN for production!",
                )
            )
            tp = hd.get("trusted_proxies", [])
            checks.append(("Trusted Proxies", True, f"{tp if tp else '[] (strict direct mode)'}"))
            checks.append(("Max Body Limit", True, f"{hd.get('max_body_bytes', 0)} bytes"))
            ab = status_data.get("autobot", {})
            checks.append(("Autobot Brain", bool(ab.get("enabled") and ab.get("worker_running")),
                           f"enabled={ab.get('enabled')} worker={ab.get('worker_running')} "
                           f"engine={ab.get('engine')} shadow={ab.get('shadow_mode')}"))

        all_ok = True
        print("🩺 Guardian Connectivity & Configuration")
        print("---------------------------------------")
        for name, ok, detail in checks:
            icon = "✅" if ok else "⚠️ "
            if not ok and name in ("Control Plane API", "Upstream Application"):
                all_ok = False
            print(f"  {icon} {name:<22}: {detail}")
        return 0 if all_ok else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
