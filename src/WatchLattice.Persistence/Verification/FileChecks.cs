namespace WatchLattice.Persistence.Verification;

/// <summary>Checks on a target file's evidence, shared by every verifier that resolves a program or DLL.</summary>
public static class FileChecks
{
    public static VerificationCheck TargetCheck(string prefix, string title, ResolvedPath resolved, FileEvidence file)
    {
        var id = prefix + "target";
        if (file.Error is not null && !file.Exists)
            return new(id, title, CheckStatus.Unknown, $"{file.Path} could not be inspected: {file.Error}");
        if (!file.Exists)
            return new(id, title, CheckStatus.Warning,
                $"{file.Path} does not exist. That is inconclusive: the entry may be left over, or waiting for a file to be placed there.");
        if (file.Error is not null)
            return new(id, title, CheckStatus.Unknown, $"{file.Path} exists but could not be read: {file.Error}");
        var facts = $"{file.Path}, {file.Length:N0} bytes, SHA-256 {file.Sha256}" + (file.FileVersion is null ? "" : $", version {file.FileVersion}");
        if (file.IsReparsePoint)
            return new(id, title, CheckStatus.Warning, facts + ". The file is a link (reparse point), so the file that runs may be elsewhere.");
        if (resolved.Kind == PathResolution.SearchOrder && resolved.Note.Contains("relative path", StringComparison.OrdinalIgnoreCase))
            return new(id, title, CheckStatus.Warning, facts + ". " + resolved.Note + " A different folder would run a different file.");
        return new(id, title, CheckStatus.Pass, facts + ".");
    }

    public static VerificationCheck SignatureCheck(string prefix, string label, SignatureEvidence signature)
    {
        var id = prefix + "signature";
        var title = $"Signature {label}";
        var kind = signature.Kind == SignatureKind.Catalog ? "a Windows catalog signature" : "an embedded signature";
        return signature.State switch
        {
            SignatureState.Valid => new(id, title, CheckStatus.Pass,
                $"Valid ({kind}), signed by {CertificateNames.CommonName(signature.Subject) ?? signature.Subject}." +
                (signature.RevocationChecked ? "" : " Certificate revocation could not be checked offline.")),
            SignatureState.NotSigned => new(id, title, CheckStatus.Warning, "The file is not signed, so its publisher cannot be confirmed."),
            SignatureState.Invalid => new(id, title, CheckStatus.Fail,
                $"The signature is not valid: {signature.Problem}. The file may have been modified after it was signed."),
            _ => new(id, title, CheckStatus.Unknown, "The signature could not be checked: " + (signature.Problem ?? "unknown error")),
        };
    }

    /// <summary>Reads a path's permissions; a probe that throws gives inconclusive evidence, never a pass.</summary>
    public static PathSecurityEvidence InspectSecurity(IPathSecurityInspector inspector, string path)
    {
        try { return inspector.Inspect(path); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return PathSecurityEvidence.Unavailable(path, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>
    /// Who can change the file or the folders that lead to it, and whether a
    /// link redirects the path. Another account that can replace what a
    /// SYSTEM or elevated entry runs can take over that entry, so that is a
    /// failure; for an entry that runs as a standard user it needs review.
    /// </summary>
    /// <param name="ownSids">For an entry that runs as a standard user: that user. The user changing their own program gains nothing.</param>
    public static VerificationCheck FolderSecurityCheck(string prefix, string label, PathSecurityEvidence security, bool runsPrivileged,
        IReadOnlyCollection<string>? ownSids = null)
    {
        var id = prefix + "folder";
        var title = $"Folder permissions {label}";
        if (security.ReparsePoints.Count > 0)
            return new(id, title, CheckStatus.Fail,
                $"The path goes through a link (reparse point): {string.Join("; ", security.ReparsePoints.Take(4))}. " +
                "The file that runs may not be the one this path names; redirecting a trusted folder is a way to make a trusted entry run something else.");
        switch (security.State)
        {
            case PathSecurityState.WritableByOthers when !runsPrivileged && ownSids is { Count: > 0 } && security.WriterSids is { Count: > 0 } writers
                && writers.All(w => ownSids.Contains(w, StringComparer.OrdinalIgnoreCase)):
                return new(id, title, CheckStatus.Pass,
                    "Only the account the entry runs as (and SYSTEM, Administrators or TrustedInstaller) can change the file or its folders, and none of them is a link.");
            case PathSecurityState.WritableByOthers:
                var who = string.Join("; ", security.Writers.Take(6));
                return runsPrivileged
                    ? new(id, title, CheckStatus.Fail,
                        $"Accounts other than SYSTEM, Administrators and TrustedInstaller can change what this privileged entry runs: {who}.")
                    : new(id, title, CheckStatus.Warning, $"Other accounts can change what this entry runs: {who}.");
            case PathSecurityState.Protected:
                return new(id, title, CheckStatus.Pass,
                    $"Only SYSTEM, Administrators, TrustedInstaller or service accounts can change the file or its folders ({security.Checked.Count} checked), " +
                    "and none of them is a link.");
            default:
                return new(id, title, CheckStatus.Unknown,
                    "The permissions of the file and its folders could not all be read, so who can change it is unknown: " + (security.Problem ?? "unknown error") + ".");
        }
    }

    /// <summary>
    /// The file is what its path says it is: its version resource names the
    /// expected original file name and the version of the folder it sits in.
    /// Missing metadata is inconclusive, not a pass.
    /// </summary>
    public static VerificationCheck IdentityCheck(string prefix, string label, FileEvidence file, string expectedName, FolderVersion folder)
    {
        var id = prefix + "identity";
        var title = $"File identity {label}";
        if (file.OriginalFilename is null || file.FileVersion is null)
            return new(id, title, CheckStatus.Unknown,
                $"The file's version resource has no {(file.OriginalFilename is null ? "original file name" : "file version")}, so it could not be matched with {expectedName} {folder}.");
        var original = file.OriginalFilename.Trim();
        var nameMatches = string.Equals(original, expectedName, StringComparison.OrdinalIgnoreCase)
            || string.Equals(original, expectedName + ".mui", StringComparison.OrdinalIgnoreCase);
        if (!nameMatches)
            return new(id, title, CheckStatus.Fail,
                $"The file says it is {original}, not {expectedName}. A renamed program in a trusted folder is a classic disguise.");
        if (!folder.MatchesFileVersion(file.FileVersion))
            return new(id, title, CheckStatus.Fail,
                $"The file's version is {file.FileVersion}, but it sits in the folder for version {folder}. An update installs matching versions.");
        return new(id, title, CheckStatus.Pass, $"{original}, version {file.FileVersion}, matching its version folder {folder}.");
    }

    /// <summary>The signer must be one of the publishers a trusted definition names. A signature never passes an entry on its own.</summary>
    public static VerificationCheck ExpectedPublisherCheck(string prefix, string label, SignatureEvidence signature, IReadOnlyList<string> expected)
    {
        var id = prefix + "publisher";
        var title = $"Publisher {label}";
        var common = CertificateNames.CommonName(signature.Subject);
        return expected.Any(e => string.Equals(e, common, StringComparison.OrdinalIgnoreCase))
            ? new(id, title, CheckStatus.Pass, $"Signed by {common}, the publisher the trusted definition expects.")
            : new(id, title, CheckStatus.Fail, $"Signed by {common ?? signature.Subject ?? "(no subject)"}, but the trusted definition expects {string.Join(" or ", expected)}.");
    }

    public static VerificationCheck PublisherCheck(string prefix, string label, SignatureEvidence signature, string? expected,
        IReadOnlyList<string> familiarPublishers)
    {
        var id = prefix + "publisher";
        var title = $"Publisher {label}";
        var common = CertificateNames.CommonName(signature.Subject);
        var organization = CertificateNames.Organization(signature.Subject);
        if (expected is not null)
            return string.Equals(common, expected, StringComparison.OrdinalIgnoreCase)
                ? new(id, title, CheckStatus.Pass, $"Signed by {common}, the publisher the trusted baseline expects.")
                : new(id, title, CheckStatus.Fail, $"Signed by {common ?? signature.Subject}, but the trusted baseline expects {expected}.");
        var familiar = string.Equals(organization, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase)
            || familiarPublishers.Any(p => string.Equals(p, common, StringComparison.OrdinalIgnoreCase) || string.Equals(p, organization, StringComparison.OrdinalIgnoreCase));
        return familiar
            ? new(id, title, CheckStatus.Pass, $"Signed by {common} ({organization}), a familiar publisher.")
            : new(id, title, CheckStatus.Warning,
                $"Signed by {common ?? signature.Subject}{(organization is null ? "" : $" ({organization})")}, which is not a familiar publisher. " +
                "Add it to Persistence:FamiliarPublishers if you trust it.");
    }
}
