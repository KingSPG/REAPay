# REAPay Threat Model & Security Controls

1. **Untrusted Binary & Model Artifacts**:
   - *Threat*: Code execution via malicious binaries or crafted `.pt`/`.pkl` pickle payloads.
   - *Control*: All binary and model inspections (`ELF`, `PE`, `Mach-O`, `GGUF`, `Safetensors`) read headers safely without `pickle.loads()`. Python `pickletools.genops()` scans opcodes statically and flags `GLOBAL`/`REDUCE` sinks. Dynamic execution requires `reapay.sandbox` (`network=False`, non-root, read-only input mount, memory/CPU/timeout caps).
2. **Server-Side Request Forgery (SSRF) in Downloader**:
   - *Threat*: `reapay.downloader` tricked into fetching cloud metadata (`169.254.169.254`) or private LAN endpoints.
   - *Control*: Hostnames and resolved IPs are checked via `ipaddress` before connecting; private, loopback, link-local, multicast, and reserved ranges are rejected. Only `http`/`https` schemes and allowlisted domains (when configured) are permitted.
3. **Credential & Secret Leakage**:
   - *Threat*: Captured API headers, cookies, or hardcoded secrets exported into analysis reports or logs.
   - *Control*: `reapay.api`, `reapay.protocol`, and `reapay.crypto` automatically redact `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, and matched literal secrets (`sk-...`, `ghp_...`) before persistence.
4. **Prompt Injection & Fabricated Evidence**:
   - *Threat*: Untrusted strings inside binaries/APIs manipulating AI report synthesis.
   - *Control*: Deterministic findings (`EvidenceRecord` with SHA-256 artifact hash and byte offsets) are separated from AI-synthesized summaries.
