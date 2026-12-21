"""CLI entrypoint for Guardian Suite (`serve`, `compile`, `verify`, `status`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import urllib.request
from pathlib import Path

from .server import GuardianRuntime


def _auth_headers(token: str = "") -> dict:
    hdrs: dict = {}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    return hdrs


def _post_json(url: str, payload: dict, token: str = "") -> dict:
    data = json.dumps(payload).encode("utf-8")
    hdrs = {"Content-Type": "application/json", **_auth_headers(token)}
    req = urllib.request.Request(url, data=data, headers=hdrs, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get_json(url: str, token: str = "") -> dict:
    req = urllib.request.Request(url, headers=_auth_headers(token), method="GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="guardian",
        description="Guardian Suite — Language-Agnostic 3-in-1 Shield, Sparring Partner (ARTEX/Decepticon), & Police Advisor",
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
    p_serve.add_argument("--autobot-shadow", action="store_true", help="Deploy newly learned Autobot AI rules in Shadow/Monitor mode first")
    p_serve.add_argument("--trusted-proxies", default=None, help="Comma-separated trusted proxy IPs/CIDRs allowed to set X-Forwarded-For & X-Guardian-Actor (default: 127.0.0.1,::1; pass '' to trust none)")
    p_serve.add_argument("--max-body-bytes", type=int, default=None, help="Max allowed HTTP request body size in bytes (default: 1048576 = 1 MiB)")
    p_serve.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""), help="Protect Dashboard & Control API (:9090) with Bearer / Basic Auth token")

    p_compile = sub.add_parser("compile", help="Compile recorded sparring session into Learned Immunity Policy")
    p_compile.add_argument("--control", default="http://127.0.0.1:9090")
    p_compile.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""))
    p_compile.add_argument("--stay-sparring", action="store_true")

    p_verify = sub.add_parser("verify", help="Run Closed-Loop Replay Proof-of-Fix against Shield")
    p_verify.add_argument("--control", default="http://127.0.0.1:9090")
    p_verify.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""))

    p_status = sub.add_parser("status", help="Inspect Guardian runtime status & active policy")
    p_status.add_argument("--control", default="http://127.0.0.1:9090")
    p_status.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""))

    p_autobot = sub.add_parser("autobot", help="Inspect Autobot AI Brain learned baselines & insights")
    p_autobot.add_argument("--control", default="http://127.0.0.1:9090")
    p_autobot.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""))

    p_qs = sub.add_parser(
        "quickstart",
        help="1-command interactive sandbox: start Demo App + Guardian Suite + run live attack simulation",
    )
    p_qs.add_argument("--shield-port", type=int, default=8080)
    p_qs.add_argument("--control-port", type=int, default=9090)
    p_qs.add_argument("--app-port", type=int, default=3000)
    p_qs.add_argument("--policy", default="./quickstart_policy.json")
    p_qs.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""))
    p_qs.add_argument("--no-sim", action="store_true", help="Start servers only without running automatic simulation")
    p_qs.add_argument("--exit-after-sim", action="store_true", help="Exit immediately after simulation completes (for CI/testing)")

    args = parser.parse_args(argv)

    if args.command == "serve":
        tp_list = None
        if args.trusted_proxies is not None:
            tp_list = [p.strip() for p in args.trusted_proxies.split(",") if p.strip()]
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
            autobot_shadow_mode=True if args.autobot_shadow else None,
            trusted_proxies=tp_list,
            max_body_bytes=args.max_body_bytes,
            control_token=args.control_token or None,
        )
        sp, cp = rt.start(blocking=False)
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

    if args.command == "autobot":
        res = _get_json(f"{args.control}/api/v1/autobot/status", token=args.control_token)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "quickstart":
        root_dir = Path(__file__).resolve().parent.parent
        if str(root_dir) not in sys.path:
            sys.path.insert(0, str(root_dir))
        from examples.demo_app import start_demo_app
        from examples.simulate_attack import run_simulation

        demo_srv, demo_port = start_demo_app("127.0.0.1", args.app_port)
        threading.Thread(target=demo_srv.serve_forever, daemon=True, name="demo-upstream").start()

        rt = GuardianRuntime(
            upstream_url=f"http://127.0.0.1:{demo_port}",
            policy_path=args.policy,
            shield_host="127.0.0.1",
            shield_port=args.shield_port,
            control_host="127.0.0.1",
            control_port=args.control_port,
            mode="sparring",
            autonomy="guarded",
            control_token=args.control_token or None,
        )
        rt.policy.tarpit_delay_ms = 200
        sp, cp = rt.start(blocking=False)

        print("🚀 Guardian Suite Quickstart Sandbox aktif!")
        print(f"   ├─ Demo Upstream : http://127.0.0.1:{demo_port}")
        print(f"   ├─ Shield Proxy  : http://127.0.0.1:{sp}  (arahkan curl/browser/scanner ke sini)")
        print(f"   ├─ Dashboard UI  : http://127.0.0.1:{cp}  (auth={'ON' if rt.control_token else 'OFF'})")
        print(f"   └─ Policy File   : {args.policy}")

        if not args.no_sim:
            run_simulation(
                shield_url=f"http://127.0.0.1:{sp}",
                control_url=f"http://127.0.0.1:{cp}",
                control_token=rt.control_token,
                verbose=True,
            )

        if args.exit_after_sim:
            rt.stop()
            demo_srv.shutdown()
            demo_srv.server_close()
            return 0

        print("\n💡 Coba tes manual di terminal lain sekarang:")
        print(f"   curl 'http://127.0.0.1:{sp}/api/products?q=Pro'                         # Normal -> 200 OK")
        print(f"   curl 'http://127.0.0.1:{sp}/api/products?q=x%27%20OR%201=1--'           # SQLi   -> 403 Blocked")
        print(f"   curl 'http://127.0.0.1:{sp}/api/products?q=%7B%7B7*7%7D%7D'             # SSTI   -> 403 Blocked")
        print(f"   curl 'http://127.0.0.1:{sp}/api/internal/debug-export'                  # Canary -> 200 Decoy + Tarpit")
        print("\nTekan Ctrl+C untuk berhenti...")
        try:
            for t in rt._threads:
                t.join()
        except KeyboardInterrupt:
            print("\nStopping Guardian Quickstart Sandbox...")
            rt.stop()
            demo_srv.shutdown()
            demo_srv.server_close()
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
