# Aegis-Graph Commercial Licensing & Pricing

Aegis-Graph is **free for personal, academic, independent security research, and private 30-day non-production evaluation** under our [Source-Available Noncommercial License](LICENSE).

Any **company, business, commercial organization, SaaS provider, contractor, or revenue-generating deployment** requires a paid **Commercial License**.

---

## Licensing Tiers

| Tier | Price | Included Rights & Capabilities |
| --- | --- | --- |
| **Noncommercial / Evaluation** | **$0** | Personal projects, university research, and private non-production evaluation (up to 30 days). **No commercial or business use.** |
| **Pro / Startup** | **$499 / month** *(or $4,990 / year)* | Commercial production rights for up to **10 runtime hosts / CI build pipelines**, Crown-Jewel Remote Enclave, TEE ephemeral sealing, polymorphic per-lease JIT, commercial `.aegis` bundle distribution, signed `AEGIS-LIC-V1` offline license key. |
| **Enterprise** | **$2,499 / month** *(or $24,990 / year)* | **Unlimited** runtime hosts & CI pipelines, HashiCorp Vault Transit/PKI + AWS KMS + Enterprise PKI chain support, dedicated CA-gated forensic auditor workflows, priority security patches, commercial SLA, custom MSA & invoice billing. |
| **OEM / Redistributable** | **Custom** | Rights to embed, white-label, or bundle Aegis-Graph inside your own commercial SDK, game anti-cheat, developer tool, or managed security product. |

---

## When Do You Need a Paid Commercial License?

You need a paid Commercial License if your organization:
1. Runs `aegis ca-server`, `aegis protect`, `aegis run`, or `aegis recover` in any **commercial, corporate, staging, or production environment** beyond a 30-day private evaluation.
2. Ships or distributes `.aegis`-protected WebAssembly binaries as part of a **commercial product, SaaS, desktop/mobile app, or paid client engagement**.
3. Uses Aegis-Graph's CA-gated AI forensic engine (`ai_engine/`) as part of a **commercial security consulting, auditing, or managed service**.

---

## How to Purchase a Commercial License

1. **Direct Invoice / Fast-Track Checkout (Recommended for Businesses):**
   - Email **[bizzono2@gmail.com](mailto:bizzono2@gmail.com?subject=Aegis-Graph%20Commercial%20License%20Inquiry)** with:
     - Organization name & billing email
     - Desired tier (**Pro**, **Enterprise**, or **OEM**)
     - Estimated runtime hosts / deployment environment (Built-in CA, Vault, AWS KMS, or TEE)
   - Or open a **[Commercial License Request](https://github.com/bizzono/aegis-graph/issues/new?template=commercial_license.md)** directly on GitHub.
2. **Instant Offline Key Delivery:**
   - Upon payment confirmation, you receive a cryptographically signed **ECDSA P-256 offline commercial license token** (`AEGIS-LIC-V1...`) bound to your organization and tier—no phone-home telemetry required.
   - Activate in CI/CD or production via environment variable:
     ```bash
     export AEGIS_COMMERCIAL_LICENSE_KEY="AEGIS-LIC-V1.<payload>.<signature>"
     export AEGIS_LICENSE_PUBKEY_PATH="/path/to/aegis_vendor.pub.pem"
     aegis license verify --token "$AEGIS_COMMERCIAL_LICENSE_KEY" --pub-key "$AEGIS_LICENSE_PUBKEY_PATH"
     ```

---

## Questions, Custom Deployments & Enterprise Support

Need custom hardware TEE integration (AWS Nitro Enclaves, AMD SEV-SNP, Intel TDX), FIPS PKI integration, or volume enterprise licensing?

Contact **bizzono** directly at **[bizzono2@gmail.com](mailto:bizzono2@gmail.com)**.
