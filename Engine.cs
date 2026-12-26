global using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32;
namespace TitanAV;

public record Finding(string FilePath, string Level, string Category, string Severity,
    string Sha256, string Engine, string Reason, string Action)
{
    public string Name => Path.GetFileName(FilePath);
}

public static class Engine
{
    static readonly string Base = AppContext.BaseDirectory;
    static readonly string Defender = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender", "MpCmdRun.exe");
    static readonly HashSet<string> Risky = new(".exe .dll .scr .com .bat .cmd .ps1 .vbs .js .jse .wsf .hta .msi .jar .lnk .inf".Split(' '), StringComparer.OrdinalIgnoreCase);

    public static async Task<(List<Finding> Found, int Count, List<string> Warnings)> Scan(
        IEnumerable<string> targets, IProgress<string> progress, CancellationToken ct)
    {
        var found = new Dictionary<string, Finding>(StringComparer.OrdinalIgnoreCase);
        var warnings = new List<string>();
        int count = 0;
        var bad = LoadHashes();
        var yara = Path.Combine(Base, "yara64.exe");
        if (!File.Exists(yara)) warnings.Add("YARA yok");
        foreach (var target in targets.Distinct())
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report("Microsoft Defender tarıyor: " + target);
            await DefenderScan(target, found, warnings, ct);
            IEnumerable<string> files = File.Exists(target) ? new[] { target } :
                Directory.Exists(target) ? Directory.EnumerateFiles(target, "*", new EnumerationOptions
                { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint }) : Array.Empty<string>();
            await Task.Run(async () =>
            {
                foreach (var f in files)
                {
                    ct.ThrowIfCancellationRequested();
                    count++;
                    if (!Risky.Contains(Path.GetExtension(f)) || f.StartsWith(Base, StringComparison.OrdinalIgnoreCase)) continue;
                    progress?.Report(f);
                    if (found.ContainsKey(f)) continue;
                    try
                    {
                        var hash = Hash(f);
                        if (bad.Contains(hash))
                        {
                            found[f] = new(f, "ZARARLI", "Bilinen zararlı", "Kritik", hash, "SHA-256", "İmza listesinde kayıtlı", "Karantina");
                            continue;
                        }
                        var reasons = new List<string>();
                        if (File.Exists(yara))
                        {
                            var (_, o) = await Run(yara, ct, "-w", Path.Combine(Base, "rules", "titan.yar"), f);
                            reasons.AddRange(o.Split('\n').Where(l => l.StartsWith("Titan_")).Select(l => "YARA: " + l.Split(' ')[0]));
                        }
                        if (!IsTrusted(f))
                        {
                            var n = Path.GetFileName(f).ToLowerInvariant();
                            var parts = n.Split('.');
                            if (parts.Length > 2 && new[] { "pdf", "doc", "docx", "jpg", "png", "txt", "mp4" }.Contains(parts[^2].Trim()))
                                reasons.Add("Çift uzantı (gizlenmiş dosya türü)");
                            if (n == "autorun.inf" && File.ReadAllText(f).Contains("open=", StringComparison.OrdinalIgnoreCase))
                                reasons.Add("Autorun program başlatıyor");
                        }
                        if (reasons.Count > 0)
                            found[f] = new(f, "ŞÜPHELİ", "Sezgisel", "Orta", hash, "YARA / Sezgisel", string.Join("; ", reasons), "İncele");
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                }
            }, ct);
        }
        return (found.Values.ToList(), count, warnings);
    }

    static async Task DefenderScan(string target, Dictionary<string, Finding> found, List<string> warnings, CancellationToken ct)
    {
        if (!File.Exists(Defender)) { warnings.Add("Defender bulunamadı"); return; }
        var (code, output) = await Run(Defender, ct, "-Scan", "-ScanType", "3", "-File", target, "-DisableRemediation");
        string threat = null;
        bool any = false;
        foreach (var raw in output.Split('\n'))
        {
            var parts = raw.Split(':', 2);
            if (parts.Length < 2) continue;
            var key = parts[0].Trim();
            var val = parts[1].Trim();
            if (key == "Threat") threat = val;
            else if (threat != null && key is "file" or "containerfile")
            {
                var path = val.Split("->")[0];
                string hash = "";
                try { hash = Hash(path); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                found[path] = new(path, "ZARARLI", threat.Split(':')[0], "Yüksek", hash, "Microsoft Defender", threat, "Karantina");
                any = true;
            }
        }
        if (code != 0 && !any) warnings.Add($"Defender taraması doğrulanamadı (kod {code}): {target}");
    }

    static async Task<(int, string)> Run(string exe, CancellationToken ct, params string[] args)
    {
        var psi = new ProcessStartInfo(exe) { RedirectStandardOutput = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi);
        try
        {
            var o = await p.StandardOutput.ReadToEndAsync(ct);
            await p.WaitForExitAsync(ct);
            return (p.ExitCode, o);
        }
        catch (OperationCanceledException) { p.Kill(true); throw; }
    }

    public static string Hash(string f)
    {
        using var s = File.OpenRead(f);
        return Convert.ToHexString(SHA256.HashData(s));
    }

    static HashSet<string> LoadHashes() =>
        File.ReadAllLines(Path.Combine(Base, "rules", "hashes.txt"))
            .Select(l => l.Trim()).Where(l => l.Length == 64).ToHashSet(StringComparer.OrdinalIgnoreCase);

    public static List<string> StartupTargets()
    {
        var list = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
        };
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            using var k = hive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run");
            if (k == null) continue;
            foreach (var n in k.GetValueNames())
            {
                var v = Environment.ExpandEnvironmentVariables(k.GetValue(n)?.ToString() ?? "");
                var i = v.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
                if (i > 0) list.Add(v[..(i + 4)].Trim('"'));
            }
        }
        return list;
    }

    // Windows Security Center: 4 = antivirüs, 0 = sağlıklı
    [DllImport("wscapi.dll")] static extern int WscGetSecurityProviderHealth(int provider, out int health);
    public static bool WindowsAvHealthy() => WscGetSecurityProviderHealth(4, out var h) == 0 && h == 0;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FileInfoW { public int Size; public string Path; public IntPtr Handle, Subject; }
    [StructLayout(LayoutKind.Sequential)]
    struct TrustData
    {
        public int Size; public IntPtr Policy, Sip; public int Ui, Revocation, Choice; public IntPtr File;
        public int StateAction; public IntPtr State, Url; public int Flags, Context; public IntPtr Settings;
    }
    [DllImport("wintrust.dll")] static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref TrustData data);

    static bool IsTrusted(string path)
    {
        var fi = new FileInfoW { Size = Marshal.SizeOf<FileInfoW>(), Path = path };
        var ptr = Marshal.AllocHGlobal(fi.Size);
        Marshal.StructureToPtr(fi, ptr, false);
        try
        {
            var data = new TrustData { Size = Marshal.SizeOf<TrustData>(), Ui = 2, Choice = 1, File = ptr, Flags = 0x1000 };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            return WinVerifyTrust(new IntPtr(-1), ref action, ref data) == 0;
        }
        finally { Marshal.DestroyStructure<FileInfoW>(ptr); Marshal.FreeHGlobal(ptr); }
    }
}

public record QItem(string Id, string Original, string Threat, DateTime Date);

public static class Vault
{
    static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TitanAV");
    static readonly string Store = Path.Combine(Root, "Quarantine");
    static readonly string Index = Path.Combine(Store, "index.json");
    static Vault() => Directory.CreateDirectory(Store);

    public static List<QItem> Items() => File.Exists(Index) ? JsonSerializer.Deserialize<List<QItem>>(File.ReadAllText(Index)) : new();
    static void Save(List<QItem> l) => File.WriteAllText(Index, JsonSerializer.Serialize(l));
    public static void Log(string s) => File.AppendAllText(Path.Combine(Root, "history.log"), $"{DateTime.Now:s}  {s}{Environment.NewLine}");
    public static string History() => File.Exists(Path.Combine(Root, "history.log")) ? File.ReadAllText(Path.Combine(Root, "history.log")) : "Henüz kayıt yok.";

    static void Xor(string from, string to)
    {
        using var a = File.OpenRead(from);
        using var b = new FileStream(to, FileMode.CreateNew);
        var buf = new byte[81920]; int n;
        while ((n = a.Read(buf)) > 0)
        {
            for (int i = 0; i < n; i++) buf[i] ^= 0x5A;
            b.Write(buf, 0, n);
        }
    }

    public static void Quarantine(string path, string threat)
    {
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\";
        if (Path.GetFullPath(path).StartsWith(win, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Windows sistem dosyasına otomatik dokunulmaz.");
        var item = new QItem(Guid.NewGuid().ToString("N"), path, threat, DateTime.Now);
        var dest = Path.Combine(Store, item.Id);
        Xor(path, dest);
        try { File.Delete(path); } catch { File.Delete(dest); throw; }
        var l = Items(); l.Add(item); Save(l);
        Log($"Karantina: {path} ({threat})");
    }

    public static void Restore(QItem q) { Xor(Path.Combine(Store, q.Id), q.Original); Remove(q, "Geri yüklendi"); }
    public static void Remove(QItem q, string what = "Kalıcı silindi")
    {
        File.Delete(Path.Combine(Store, q.Id));
        var l = Items(); l.RemoveAll(x => x.Id == q.Id); Save(l);
        Log($"{what}: {q.Original}");
    }
}
