using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace MissionController.Core;

public sealed record LegalDocumentSection(
    string Key, string Uri, string ShortTitle, string Title, string Summary, string FullText);

/// <summary>Community license and informational notices. Existing resource keys remain stable.</summary>
public static class AmberTheoryLegalTerms
{
    public const string OwnerEntity = "PLATTEN INDUSTRIES LLC";
    public const string ContactEmail = "plattenindustries@gmail.com";
    public const string ShortNotice =
        "AmberTheory is licensed under the MIT License or the Apache License 2.0, at your option. Commercial use is permitted. " +
        "Running it does not require accepting any EULA. " +
        "See the license texts for the full terms, including the warranty disclaimer. " +
        "Support and the Corporate edition are separate agreements; third-party licenses remain applicable.";

    public const string EulaTitle = "AmberTheory License (MIT OR Apache-2.0)";
    public const string LimitedLiabilityTitle = "Warranty and Liability Notice";
    public const string TermsOfUseTitle = "Operating Guidance and License Scope";
    public const string PrivacyPolicyTitle = "AmberTheory Privacy Policy (Local-First Zero-Telemetry Security Software)";

    public static string LicenseText { get; } = ReadLicense("AmberTheory.Licenses.MIT.txt") +
        Environment.NewLine + Environment.NewLine + ReadLicense("AmberTheory.Licenses.Apache-2.0.txt");

    // Keep the historical property name and resource URI for callers; this is not a second EULA.
    public static string EulaText { get; } = """
        AMBERTHEORY LICENSE NOTICE

        AmberTheory is licensed under the MIT License or the Apache License 2.0, at your option. Both
        complete licenses follow and control over this explanatory notice. Commercial use is
        permitted. Running a copy does not require accepting any EULA. Keep the copyright and
        license notices when you share it; under Apache-2.0, keep the NOTICE file as well.

        The eBPF programs inside the guest daemon are also available under the GNU General Public
        License, version 2 or later, because the kernel loads only GPL-compatible LSM programs. The
        NOTICE file names that exception and the third-party components, which keep their own licenses.

        Earlier versions were published under the licenses they stated (the GNU AGPL-3.0 from
        2026-09-27, all rights reserved before; NOTICE has the detail); anyone who received one keeps
        the rights it gave. Support and the Corporate edition are offered by Platten
        Industries only through a separately executed agreement. This notice does not amend any
        existing signed agreement.

        Copyright and attribution notices remain applicable. Contact: plattenindustries@gmail.com.
        Full licenses:
        """ + Environment.NewLine + LicenseText;

    public const string LimitedLiabilityText = """
        WARRANTY AND LIABILITY NOTICE

        The warranty disclaimer and limitation of liability are those of the license you use it
        under: sections 7 and 8 of the Apache License 2.0, or the MIT License's disclaimer, subject
        to applicable law. This notice imposes no additional indemnity, liability cap, jurisdiction
        or termination condition.
        A separately executed commercial or support agreement may provide its own terms; merely
        installing, viewing these notices or running Community does not execute such an agreement.

        Read SUPPORTED_POLICY.md and the platform threat model before deployment. Enforcement and
        proof cover the specified build, configuration and policy dimensions. Local administrators,
        inherited resources, telemetry loss and other documented limits require deployment-specific
        consideration. A software license is not an assurance of security or regulatory compliance.
        """;

    public const string TermsOfUseText = """
        OPERATING GUIDANCE AND LICENSE SCOPE

        This is informational guidance, not an additional license or acceptance requirement.
        Operate only systems and accounts you are authorized to administer, follow applicable law,
        review workload permissions and preserve relevant evidence. These recommendations do not
        add field-of-use restrictions or alter the permissions of either license.

        Inspect the supported-policy and threat-model documents for the exact deployment. Protect
        credentials, ledger keys and signing keys. Regex-based secret masking is best-effort, and
        local keys do not make evidence immune to privileged host manipulation.

        Operator-configured AI gateways and SIEM destinations receive data under their own terms
        and privacy policies. The operator selects those services and manages their charges and
        credentials. Review sensitive output before sharing logs or bundles.

        Independent mission outputs are not claimed by Platten Industries merely because AmberTheory
        generated them. Included third-party material retains its own rights. Trade names and marks
        remain separate from copyright permissions; neither license grants trademark permission.
        """;

    private static string ReadLicense(string resource)
    {
        using var stream = typeof(AmberTheoryLegalTerms).Assembly.GetManifestResourceStream(resource)
            ?? throw new InvalidOperationException($"The license resource {resource} is missing.");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    public const string PrivacyPolicyText = """
        AMBERTHEORY — PRIVACY POLICY
        Owner and Publisher: PLATTEN INDUSTRIES LLC (LaFayette, Georgia, United States)

        SUMMARY: AMBERTHEORY IS LOCAL-FIRST SECURITY SOFTWARE. PLATTEN INDUSTRIES LLC COLLECTS ZERO TELEMETRY, OPERATES NO CLOUD COLLECTION SERVERS FOR AMBERTHEORY, AND NEVER RECEIVES YOUR PROMPTS, API KEYS, AUDIT LEDGERS, OR HOST DATA.

        1. Zero Telemetry and No "Phone-Home"
        AmberTheory (MissionController.UI, ambertheory-mcp, ambertheory-agent, splat-canary, and ambertheory-bench) contains:
        * No usage analytics, tracking beacons, or telemetry callbacks to PLATTEN INDUSTRIES LLC;
        * No automatic crash reporting to PLATTEN INDUSTRIES LLC;
        * No cloud license-check or seat-count servers; and
        * No cloud embedding calls (semantic incident memory computes 128-dimensional embeddings entirely in-process).
        PLATTEN INDUSTRIES LLC receives zero bytes of network traffic from your AmberTheory installation.

        2. Local Data Storage on Your Host
        All operational data generated by AmberTheory is stored strictly on your local machine under your administrative control:
        * Chained Audit Ledger (`SqliteChainedAuditLedger`): Stored locally in WAL-mode SQLite under `%LOCALAPPDATA%\AmberTheory` (or `AMBERTHEORY_DB_PATH`).
        * Local Semantic Memory (`SqliteSemanticMemoryIndex`): Stored locally in SQLite using in-process vector embeddings.
        * Credential Vault (`DpapiCredentialVault`): Encrypts your AI provider API keys and tokens at rest on disk using Windows DPAPI (`CurrentUser` scope with application entropy).
        * WSL2 Guest Secrets (`ambertheory-agent`): Root-owned (`0600`) authentication token, lease ceiling (`/etc/ambertheory/policy.json`), and guest outcome signing key (`/etc/ambertheory/outcome.key`) inside your local WSL2 distribution.
        * MCP Workspace & Crash Logs: Confined to `%LOCALAPPDATA%\AmberTheory\mcp-workspace` (or `--workspace <dir>`) and `%LOCALAPPDATA%\AmberTheory\crash.log`.
        * Exported Run Records (`ComplianceArchiveExporter`): Written only to local paths you explicitly specify.

        3. Sensitive Process and Host Information
        Because AmberTheory executes system diagnostics and process containment, local ledger rows and run records may capture live OS state, including usernames, Windows SIDs, process command lines, file paths, registry paths, and network socket tables. You are the sole custodian and data controller of these local files. Clear any confidential secrets before sharing exported bundles or bug reports.

        4. Operator-Configured External Egress
        Data leaves your host ONLY when you explicitly configure and invoke an external destination:
        (a) AI Model Gateways (Anthropic Claude / Google Gemini): When you supply an API key and run an AI-assisted mission, prompts and tool outputs pass through the in-memory `RegexDataLossPreventionSanitizer` (best-effort regex masking of common secrets/PII) and `EgressFirewallHandler` before being sent directly from your host to your chosen provider under that provider's privacy policy.
        (b) SIEM & EDR Forwarders (`SiemForwarder`, `EdrIngestionBridge`): Transmit only to the Sentinel, CEF, syslog, or EDR endpoints you configure.
        (c) Network-Permitted Leases: Connect only to destinations permitted by the template or `--egress` policy.

        5. Data Retention and Cryptographic Erasure
        You may delete your local SQLite databases, DPAPI vault secrets, or logs at any time. In addition, `SqliteChainedAuditLedger` commits each chain hash to a salted digest of the payload rather than raw plaintext, enabling you (`ambertheory-mcp retain --apply`) to purge historical payload plaintext while preserving hash-chain and Merkle-root verifiability.

        6. Direct Contact
        If you email PLATTEN INDUSTRIES LLC at plattenindustries@gmail.com (for support, the Corporate edition, or security reporting), we use your contact details solely to reply and maintain project records, and never sell or rent them to third parties.
        """;

    public static IReadOnlyList<LegalDocumentSection> AllDocuments { get; } = new[]
    {
        new LegalDocumentSection(
            Key: "eula",
            Uri: "ambertheory://legal/eula",
            ShortTitle: "License",
            Title: EulaTitle,
            Summary: "License notice and the complete, unchanged MIT and Apache-2.0 texts.",
            FullText: EulaText),
        new LegalDocumentSection(
            Key: "liability",
            Uri: "ambertheory://legal/limited-liability",
            ShortTitle: "Warranty Notice",
            Title: LimitedLiabilityTitle,
            Summary: "The licenses' warranty disclaimer and liability limit; separately executed agreements remain separate.",
            FullText: LimitedLiabilityText),
        new LegalDocumentSection(
            Key: "terms",
            Uri: "ambertheory://legal/terms-of-use",
            ShortTitle: "Operating Guidance",
            Title: TermsOfUseTitle,
            Summary: "Operating guidance, configured external services and output rights; no additional Community license conditions.",
            FullText: TermsOfUseText),
        new LegalDocumentSection(
            Key: "privacy",
            Uri: "ambertheory://legal/privacy-policy",
            ShortTitle: "Privacy Policy",
            Title: PrivacyPolicyTitle,
            Summary: "100% local-first security software posture: zero phone-home telemetry, local SQLite/DPAPI storage, and salted-digest erasure.",
            FullText: PrivacyPolicyText),
    };

    public static LegalDocumentSection? TryGetByKeyOrUri(string? selector)
    {
        if (string.IsNullOrWhiteSpace(selector))
        {
            return null;
        }

        string normalized = selector.Trim().ToLowerInvariant();
        return normalized switch
        {
            "eula" or "license" or "ambertheory://legal/eula" => AllDocuments[0],
            "liability" or "limited-liability" or "limited_liability" or "ambertheory://legal/limited-liability" => AllDocuments[1],
            "terms" or "terms-of-use" or "terms_of_use" or "tou" or "ambertheory://legal/terms-of-use" => AllDocuments[2],
            "privacy" or "privacy-policy" or "privacy_policy" or "ambertheory://legal/privacy-policy" => AllDocuments[3],
            _ => AllDocuments.FirstOrDefault(d =>
                string.Equals(d.Key, normalized, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(d.Uri, normalized, StringComparison.OrdinalIgnoreCase))
        };
    }

    public static string FormatAll()
    {
        var sb = new StringBuilder();
        sb.AppendLine("================================================================================");
        sb.AppendLine("AMBERTHEORY — LEGAL AGREEMENTS & POLICIES (PLATTEN INDUSTRIES LLC)");
        sb.AppendLine("================================================================================");
        sb.AppendLine(ShortNotice);
        sb.AppendLine();

        for (int i = 0; i < AllDocuments.Count; i++)
        {
            var doc = AllDocuments[i];
            sb.AppendLine("--------------------------------------------------------------------------------");
            sb.AppendLine($"[{i + 1}/{AllDocuments.Count}] {doc.Title} ({doc.Uri})");
            sb.AppendLine("--------------------------------------------------------------------------------");
            sb.AppendLine(doc.FullText);
            sb.AppendLine();
        }

        return sb.ToString().TrimEnd();
    }
}
