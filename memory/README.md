# Shared Memory (`@gopal45-dev`)

Dual-datapack shared memory layer:
- **Raw signals datapack:** High-volume, short-retention store (fixed TTL window) for agent risk signals only.
- **Confirmed patterns datapack:** Persistent store written only upon analyst confirmation for *"have we seen this before?"* lookups.
