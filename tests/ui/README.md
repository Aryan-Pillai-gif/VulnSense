Optional browser-less UI tests (jsdom). Not part of `pytest`.

    # terminal 1 (offline-safe server with faked DNS; never touches the network)
    python tests/ui/serve_for_ui.py 8767
    # terminal 2
    npm install jsdom
    PORT=8767 node tests/ui/auth_flow.js      # manual authorization screens: create, view, scan gate, revoke, XSS-safety

    # older checks (seed data first):
    python tests/ui/seed_demo_data.py   # writes /tmp/pdfdemo.db and /tmp/demo_report.pdf (edit paths on Windows)
    node tests/ui/smoke.js ; node tests/ui/flow.js
