# First release deployment scope

The inventory lives in Deployments. A developer who already builds and runs applications can use routing without transferring ownership. The proxy does not run deployment work on the request path. No new storage, identity, cluster or CI product is part of this release.

## Decisions

| Owner | Entry in Deployments | Scope |
|---|---|---|
| Existing service or external Compose project | Connect | HTTP(S) origin or approved Docker and Podman discovery. Keep the external pipeline in control. |
| Host engine | Application | One image with an explicit internal port and readiness path, or a worker with no incoming traffic. Compose export works without engine access. |
| Supervisor | Application → Native process | Register an existing command through Processes. Only start on explicit request. |
| Pinghub-managed service group | Application → Service group | Review native or Docker Compose services together. Open the selected group from the same inventory. Retain revision rollback and recovery. |
| Sites | Website | Publish built assets or use a scoped publisher. No new framework build pipeline. |
| Host engine | Infrastructure | Private PostgreSQL with optional pgvector, MySQL, Valkey and Qdrant. Keep named volumes and explicit data deletion. |

## Boundaries and verification

1. Remove hidden recipes, inference downloads, framework generators, special database connection variables, cluster commands and retired plan dispatch. Use ordinary application settings for workers, commands and secret references. Keep TCP reachability in diagnostics. A port check does not deploy a service.
2. Remove duplicate stack navigation and obsolete runtime discovery. Distinguish existing Compose from generated groups and isolate generated project names. Refuse ambiguous ownership. Leave pre-release data untouched, including unsupported files. No conversion, cleanup of personal data, or automatic service takeover.
3. Correct the existing request explanation contract and listener selection. Explain the scope of a simulation. Keep historical observations distinct. Preserve supported Traefik routing precedence on import or refuse ambiguous translation. Check overlaps including exact and prefix matches.
4. Update tests and operator guidance. Only after the edits, run locked builds, workspace tests, browser and end-to-end checks, deployment and reliability fixtures on macOS and Ubuntu. Exercise isolated Docker and rootless Podman where available. Confirm optional CI stays off and initial compressed assets stay below 120 KiB. Record failures, batch corrections and rerun affected checks.
5. Use only disposable state for testing. Check cleanup of created projects, volumes and temporary resources. Keep the branch available for review. Do not publish, merge or change running installations.
