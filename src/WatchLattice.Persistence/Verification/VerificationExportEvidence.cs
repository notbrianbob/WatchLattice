using System.Globalization;
using System.Text;
using WatchLattice.Common.Alerts;

namespace WatchLattice.Persistence.Verification;

/// <summary>
/// Fills an alert export's evidence columns from stored verification records:
/// the complete definitions logged with the alert (not the message's
/// excerpts), every check of the newest run, what changed, and each target's
/// file, signature and folder evidence. Read-only.
/// </summary>
public sealed class VerificationExportEvidence : IAlertEvidenceSource
{
    private readonly Func<ProtectionAlert, VerificationRecord?> _lookup;

    public VerificationExportEvidence(Func<ProtectionAlert, VerificationRecord?> lookup) => _lookup = lookup;

    /// <summary>Evidence from the hub's findings and the current user's own manual checks.</summary>
    public static VerificationExportEvidence From(VerificationFindings findings)
    {
        findings.Refresh();
        return new(findings.ForAnyAlert);
    }

    public IReadOnlyDictionary<string, string>? For(ProtectionAlert alert)
    {
        var record = _lookup(alert);
        if (record is null) return null;
        var run = record.Latest;
        var values = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["Before"] = record.Original.Before ?? "",
            ["After"] = record.Original.After ?? "",
        };
        if (run is null)
        {
            values["VerificationOutcome"] = "Not verified";
            return values;
        }
        values["VerificationOutcome"] = VerificationFindings.OutcomeText(run.Outcome);
        values["VerificationSummary"] = run.Summary;
        values["VerifiedAtUtc"] = run.CompletedAt.UtcDateTime.ToString("o", CultureInfo.InvariantCulture);
        values["VerifiedAs"] = $"{run.CheckedAs} ({run.Trigger.ToString().ToLowerInvariant()})";
        values["Component"] = run.Component ?? "";
        values["Checks"] = string.Join("\n", run.Checks.Select(c => $"[{c.Status}] {c.Id}: {c.Title}: {c.Detail}"));
        values["LoggedChanges"] = Changes(run.LoggedChanges);
        values["ChangesSinceAlert"] = Changes(run.ChangesSinceAlert);
        values["Targets"] = string.Join("\n", run.Actions.Select(Target));
        values["CurrentDefinition"] = run.CurrentDefinition ?? "";
        values["VerificationErrors"] = string.Join("\n", run.Errors);
        values["VerificationRuns"] = string.Join("\n", record.Runs.Select(r =>
            $"{r.CompletedAt.UtcDateTime.ToString("o", CultureInfo.InvariantCulture)} {r.Trigger} as {r.CheckedAs}: {VerificationFindings.OutcomeText(r.Outcome)}"));
        return values;
    }

    private static string Changes(IReadOnlyList<FieldChange> changes) =>
        string.Join("\n", changes.Select(c => $"{c.Field} [{c.Area}]: {c.Before ?? "(none)"} → {c.After ?? "(none)"}"));

    private static string Target(ActionEvidence action)
    {
        var text = new StringBuilder($"Action {action.Index + 1}: {action.Summary}");
        void Add(string name, string? value)
        {
            if (!string.IsNullOrEmpty(value)) text.Append("; ").Append(name).Append('=').Append(value);
        }
        Add("clsid", action.ClassId);
        Add("package", action.Package);
        Add("registration", action.RegistrationLocation);
        Add("path", action.ResolvedPath);
        if (action.File is { } file)
        {
            Add("exists", file.Exists ? "yes" : "no");
            Add("sha256", file.Sha256);
            Add("size", file.Length?.ToString(CultureInfo.InvariantCulture));
            Add("version", file.FileVersion);
            Add("originalName", file.OriginalFilename);
            Add("company", file.CompanyName);
            Add("reparsePoint", file.IsReparsePoint ? "yes" : null);
            Add("fileError", file.Error);
            if (file.Signature is { } signature)
            {
                Add("signature", $"{signature.State} ({signature.Kind})");
                Add("signer", signature.Subject);
                Add("issuer", signature.Issuer);
                Add("thumbprint", signature.Thumbprint);
                Add("signatureProblem", signature.Problem);
            }
        }
        if (action.Security is { } security)
        {
            Add("folderSecurity", security.State.ToString());
            Add("writers", string.Join(" | ", security.Writers));
            Add("links", string.Join(" | ", security.ReparsePoints));
            Add("securityProblem", security.Problem);
        }
        foreach (var note in action.Notes ?? Array.Empty<string>()) Add("note", note);
        return text.ToString();
    }
}
