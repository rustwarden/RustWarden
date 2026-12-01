# graphify

This project has a knowledge graph at graphify-out/ with god nodes, community structure, and cross-file relationships.

Rules:
- When graphify-out/graph.json exists, run `graphify query "<question>"` before your first grep, search or source-file read for a codebase question, and put this rule in every subagent prompt that explores code. Read raw files only for lines the graph or an earlier read already located. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for focused concepts. These return a scoped subgraph, usually much smaller than GRAPH_REPORT.md or raw grep output.
- If graphify-out/wiki/index.md exists, use it for broad navigation instead of raw source browsing.
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no API cost).
- A committed graphify-out/graph.json is rewritten whole on every build, so a large diff to it in a pull request is expected. Do not flag it as churn or suggest skipping the graph rebuild or its hooks.

# Version control

- Do not commit or push automatically. Only commit or push when the user explicitly asks. When asked, use a message that says what changed and why.
- If a push is rejected because the remote has new commits, fetch, rebase onto the remote branch, resolve any conflicts yourself, and push again.
- Never force-push.
- Stop and ask only when a conflict is a logic clash: two changes modify the same function or behavior in incompatible ways.

# Versioning

- After each new feature commit, increment the minor version (the middle number) by 1 and reset the patch: 1.1 becomes 1.2, 1.2.1 becomes 1.3.
- After each bug fix commit, increment the patch version (the last number) by 1: 1.2 becomes 1.2.1, 1.2.1 becomes 1.2.2.
- The version lives in Cargo.toml. Keep it in step with each commit.
- On the dev branch, never bump the version to 2.0.0 (or any 2.x). 2.0.0 is reserved for the next main branch build. If a bump would reach it, stop and ask.

# File updates

- Update the changes.md file with new changes. It is a feature log, so you are free to edit existing entries that have changed if needed. Update it after each successful change or feature.
- Several people work on this codebase, so every entry you add or edit must name who made the change, using the git user name of the person you are working for (e.g. connor). Put the name at the start of the entry, such as `- [connor] feat: ...`. When you edit an existing entry, keep the original author's name and add yours if it is a different person.
- README.md is a short overview and FEATURES.md is the full feature list. For user-visible features, add them to FEATURES.md in full, and update README.md only if the short summary or its "What it does" list is affected.
- For every new feature, also document it on the GitHub Pages documentation site. The site is built with MkDocs from `docs/` (see `mkdocs.yml`), so add or update the relevant page under `docs/` and add new pages to the `nav` in `mkdocs.yml`. Do this in the same commit as the feature.
- Where applicable and possible, add screenshots of the new feature to that documentation by running the Screenshots workflow (`.github/workflows/screenshots.yml`, run via Actions > Screenshots > Run workflow). It renders Demo-mode screenshots and commits them to `docs/screenshots/`, so add the feature to the screenshot set if needed and reference the images from the docs page. If the workflow fails, fix the workflow errors (as a separate fix commit with a patch bump) and re-run it until the screenshots are produced.

# Project rules

- Every new feature must work in Demo mode as well as Live mode. MockBackend in src/demo.rs mirrors LiveBackend (src/live/mod.rs) behind the Backend trait in src/data.rs, so add the feature to both.
- Windows and Linux (Ubuntu/Debian, Wayland) always have feature parity. A feature made for one platform must also work on the other, or be hidden there: gate it in the UI and in Settings so a platform that can't run it never shows a control, alert or setting for it (as Driver mode controls are hidden unless supported). Never ship a button that fails with "not supported". When a feature can't be done on the other platform yet, hide it and record the gap in the list of Windows features Linux doesn't have, in `docs/getting-started/install-linux.md`.
- Both platforms build together and release together. The release workflows build and test Windows and Linux (.exe and .deb) in one run; if either build or test fails, no release is published for either. Keep both compiling at every commit: check the Windows target as well as Linux before committing.
- Platform code lives behind `#[cfg(windows)]` / `#[cfg(not(windows))]`. Each module in `src/sys/` has a Windows implementation and a Linux one in `src/sys/linux/` with the same public API, so the code above `sys/` stays platform-neutral. Do not use the `windows` crate outside the Windows implementations.
- Linux splits privileges: a root daemon does the privileged work (firewall, capture, accounting) and the unprivileged window talks to it. Both ship in the one `.deb`, which must install with `apt install ./file.deb` on Ubuntu. Wayland is required; do not rely on X11-only behaviour such as absolute window positioning or reading the global cursor.
- The primary Linux target is Ubuntu 26.04 (Wayland only, AppArmor enforcing); Debian/RPM-family compatibility is secondary. The .deb ships AppArmor profiles for the daemon and the window, and anything that needs a kernel or sandbox facility (netlink, nftables, /proc of other users, unprivileged user namespaces for WebKitGTK) must work under them or degrade by hiding the feature. Test with AppArmor on, and treat AppArmor DENIED lines as bugs.
- VPN adapters (PIA, WireGuard, OpenVPN, Tailscale and similar) must be detected on both platforms so tunnel traffic is not counted twice, and the VPN features (kill switch, DNS leak check, P2P guard) work on both.
- Never block the UI thread; use background workers.
- Anything that creates firewall rules or QoS policies must tag them as owned by RustWarden and be reversible and removable in bulk.
- Secrets, tokens and webhook URLs are stored with DPAPI on Windows (src/sys/dpapi.rs) and the equivalent per-user protection on Linux (src/sys/linux/dpapi.rs).
- Local-first: no outbound network calls for a feature unless the user has enabled it. New network-using features are off by default.
- Add unit tests for new logic, and run `cargo fmt`, `cargo clippy` and `cargo test` before committing.
- If a prompt asks you to research feasibility first and the result is not viable, stop and ask before implementing an alternative. Do not commit half-working features.
- One commit per feature (so each gets its own minor version bump); fixes found along the way are separate commits with a patch bump.
