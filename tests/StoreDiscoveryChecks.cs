using System.Text;
using SecretMask;

internal static class StoreDiscoveryChecks
{
    public static void Run(string home, Action<bool, string> check)
    {
        string Store(string? id = null)
        {
            var folder = Path.Combine(home, ".microsoft", "usersecrets", id ?? Guid.NewGuid().ToString());
            return Path.Combine(Directory.CreateDirectory(folder).FullName, "secrets.json");
        }

        void Blocked(SecretIndex index, string name)
        {
            try { index.Refresh(); }
            catch (Exception ex) when (ex is InvalidDataException or FileNotFoundException)
            {
                check(true, name);
                return;
            }
            check(false, name);
        }

        const string originalData = """{"Token":"fixture-old"}""";
        const string rotatedData = """{"Token":"fixture-new"}""";
        static string Replay(SecretIndex index) => Encoding.UTF8.GetString(index.Refresh()
            .Filter("""{"input":"fixture-old fixture-new"}"""u8.ToArray()).Body);
        const string both = """{"input":"[SECRET] [SECRET]"}""";
        var settings = Settings.Parse(["--chatgpt", "--state-dir", home, "--discover"]);
        var original = Store();
        var copy = Store();
        var other = Store("permanent");
        File.WriteAllText(original, originalData);
        File.WriteAllText(other, """{"Password":"fixture-unrelated"}""");

        // Both the original and the copy can have GUIDs. Directory listing order is arbitrary.
        File.Copy(original, copy);
        foreach (var missing in new[] { original, copy })
        {
            var startup = new SecretIndex(settings);
            startup.Refresh();
            File.Delete(missing);
            check(Replay(startup) == """{"input":"[SECRET] fixture-new"}""",
                missing == original ? "startup duplicate first path removed" : "startup duplicate second path removed");
            File.WriteAllText(missing, originalData);
            startup.Refresh();
            File.Delete(missing);
            check(Replay(startup) == """{"input":"[SECRET] fixture-new"}""",
                missing == original ? "repeat isolation first path" : "repeat isolation second path");
            File.WriteAllText(missing, originalData);
            startup.Refresh();
            File.Delete(missing == original ? copy : original);
            Blocked(startup, missing == original ? "surviving second path stays required" : "surviving first path stays required");
            File.WriteAllText(missing == original ? copy : original, originalData);
        }
        var allGone = new SecretIndex(settings);
        allGone.Refresh();
        File.Delete(original);
        File.Delete(copy);
        Blocked(allGone, "a different store cannot replace both startup duplicates");

        var index = new SecretIndex(settings);
        File.WriteAllText(original, originalData);
        index.Refresh();
        File.Copy(original, copy);
        var another = Store();
        File.Copy(original, another);
        index.Refresh();
        File.Delete(original);
        Blocked(index, "copies cannot replace an established original");
        File.WriteAllText(original, rotatedData);
        File.Delete(copy);
        File.Delete(another);
        check(Replay(index) == both, "rotation and two isolated stops between requests preserve history");

        File.WriteAllText(copy, originalData);
        index.Refresh();
        File.WriteAllText(copy, rotatedData);
        index.Refresh();
        File.Delete(copy);
        Blocked(index, "editing a unique GUID store to match another does not make it optional");
        File.WriteAllText(copy, rotatedData);
        check(Replay(index) == both, "restoring a required path recovers immediately");

        var changed = new SecretIndex(settings);
        changed.Refresh();
        File.WriteAllText(copy, originalData);
        check(Replay(changed) == both, "independent edit makes an isolated store unique");
        File.WriteAllText(copy, rotatedData);
        changed.Refresh();
        File.Delete(copy);
        Blocked(changed, "reverting an independently edited copy cannot relax protection");

        File.Copy(original, copy);
        var explicitFile = new SecretIndex(settings with { Files = [copy] });
        explicitFile.Refresh();
        File.Delete(copy);
        Blocked(explicitFile, "an explicit file remains required even when it duplicates a discovered file");
        var regular = new SecretIndex(settings);
        regular.Refresh();
        var ordinary = Store("permanent-copy");
        File.Copy(original, ordinary);
        regular.Refresh();
        File.Delete(ordinary);
        Blocked(regular, "a non-GUID project remains required even with identical contents");

        var broken = new SecretIndex(settings);
        broken.Refresh();
        File.Copy(original, copy);
        broken.Refresh();
        File.WriteAllText(copy, "{");
        Blocked(broken, "malformed isolated store blocks refresh");
        File.Delete(copy);
        Blocked(broken, "disappearance cannot bypass an invalid isolated edit");
        var invalid = new SecretIndex(settings);
        invalid.Refresh();
        File.WriteAllText(copy, "{");
        Blocked(invalid, "new unreadable copy is never trusted");
        File.Delete(copy);
        Blocked(invalid, "a failed first read cannot establish a copy");
        File.Delete(original);
        File.Delete(other);

        var requireValue = new SecretIndex(Settings.Parse(["--chatgpt", "--state-dir", home,
            "--discover", "--allow-removed-secret-files"]));
        Blocked(requireValue, "allowing file removal alone still requires an initial value");
        File.WriteAllText(original, originalData);
        File.WriteAllText(other, rotatedData);
        requireValue.Refresh();
        File.Delete(original);
        check(Replay(requireValue) == both, "partial deletion works with nonempty discovery required");
        File.Delete(other);
        Blocked(requireValue, "retained history cannot satisfy a nonempty scan requirement");
        File.WriteAllText(other, rotatedData);
        check(Replay(requireValue) == both, "a nonempty scan recovers with history intact");
        File.Delete(other);

        var defaults = Settings.Parse(["--chatgpt", "--state-dir", home, "--discover",
            "--allow-empty-secrets", "--allow-removed-secret-files"]);
        var session = new SecretIndex(defaults);
        File.WriteAllText(original, originalData);
        session.Refresh();
        File.Delete(original);
        check(Replay(session) == """{"input":"[SECRET] fixture-new"}""",
            "removing the only file preserves previously observed values in the current index");
        check(Replay(new SecretIndex(defaults)) == """{"input":"fixture-old fixture-new"}""",
            "a fresh index cannot restore values from a deleted file");
    }
}
