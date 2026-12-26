using System.Windows;
using Microsoft.Win32;
namespace TitanAV;

public partial class MainWindow : Window
{
    CancellationTokenSource cts;
    readonly List<FileSystemWatcher> watchers = new();
    readonly System.Collections.ObjectModel.ObservableCollection<Finding> results = new();
    readonly SemaphoreSlim gate = new(1);
    string lastScan = "henüz yok";
    static string Folder(Environment.SpecialFolder f) => Environment.GetFolderPath(f);
    static string Downloads => Path.Combine(Folder(Environment.SpecialFolder.UserProfile), "Downloads");

    public MainWindow() { InitializeComponent(); ShowResults(); Refresh(); }

    void Refresh()
    {
        var threats = results.Count;
        Title1.Text = threats > 0 ? $"{threats} tehdit bulundu" : Engine.WindowsAvHealthy() ? "Windows koruması etkin" : "Windows korumasını kontrol edin";
        Info.Text = $"Son tarama: {lastScan}   |   Karantinada: {Vault.Items().Count} dosya";
    }
    void ShowResults() { Grid1.ItemsSource = results; RestoreBtn.IsEnabled = DeleteBtn.IsEnabled = false; }

    async void Scan_Click(object s, RoutedEventArgs e)
    {
        var targets = new List<string>();
        switch ((string)((FrameworkElement)s).Tag)
        {
            case "quick":
                targets.AddRange(new[] { Downloads, Folder(Environment.SpecialFolder.DesktopDirectory), Path.GetTempPath() });
                targets.AddRange(Engine.StartupTargets()); break;
            case "full": targets.AddRange(DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => d.Name)); break;
            case "usb": targets.AddRange(DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable && d.IsReady).Select(d => d.Name)); break;
            case "startup": targets = Engine.StartupTargets(); break;
            case "folder": var dlg = new OpenFolderDialog(); if (dlg.ShowDialog() == true) targets.Add(dlg.FolderName); break;
            case "file": var f = new OpenFileDialog(); if (f.ShowDialog() == true) targets.Add(f.FileName); break;
        }
        if (targets.Count == 0) { Status.Text = "Taranacak hedef seçilmedi."; return; }
        results.Clear(); ShowResults();
        Scans.IsEnabled = false; Bar.IsIndeterminate = true; cts = new();
        await gate.WaitAsync();
        try
        {
            var r = await Engine.Scan(targets, new Progress<string>(t => { if (Bar.IsIndeterminate) Status.Text = t; }), cts.Token);
            Bar.IsIndeterminate = false;
            foreach (var x in r.Found) Handle(x);
            lastScan = DateTime.Now.ToString("g");
            Status.Text = $"{r.Count} dosya gezildi, {r.Found.Count} bulgu. " +
                (r.Warnings.Count > 0 ? "Uyarı: " + string.Join(" | ", r.Warnings) : "Bilinmeyen tehditler yine de olabilir.");
            Vault.Log(Status.Text);
        }
        catch (OperationCanceledException) { Status.Text = "Tarama durduruldu."; }
        catch (Exception ex) { Status.Text = "Tarama hatası: " + ex.Message; }
        finally { gate.Release(); Scans.IsEnabled = true; Bar.IsIndeterminate = false; Refresh(); }
    }

    // Kesin tehditler otomatik karantinaya (geri alınabilir), şüpheliler kullanıcıya sorulur
    void Handle(Finding x)
    {
        if (x.Level == "ZARARLI")
        {
            try { Vault.Quarantine(x.FilePath, x.Reason); x = x with { Action = "Karantinaya alındı" }; }
            catch (Exception ex) { x = x with { Action = "Alınamadı: " + ex.Message }; }
        }
        results.Add(x);
    }

    void Realtime_Click(object s, RoutedEventArgs e)
    {
        watchers.ForEach(w => w.Dispose()); watchers.Clear();
        if (Realtime.IsChecked != true) return;
        foreach (var dir in new[] { Downloads, Folder(Environment.SpecialFolder.DesktopDirectory), Folder(Environment.SpecialFolder.Startup) })
        {
            if (!Directory.Exists(dir)) continue;
            var w = new FileSystemWatcher(dir) { IncludeSubdirectories = true, InternalBufferSize = 65536 };
            w.Created += (_, a) => OnNewFile(a.FullPath);
            w.Renamed += (_, a) => OnNewFile(a.FullPath);
            w.EnableRaisingEvents = true;
            watchers.Add(w);
        }
    }

    async void OnNewFile(string path)
    {
        await Task.Delay(2000);
        await gate.WaitAsync();
        try
        {
            if (!File.Exists(path)) return;
            var r = await Engine.Scan(new[] { path }, null, CancellationToken.None);
            await Dispatcher.InvokeAsync(() =>
            {
                foreach (var x in r.Found) { Handle(x); System.Media.SystemSounds.Exclamation.Play(); WindowState = WindowState.Normal; Activate(); }
                Refresh();
            });
        }
        catch (Exception ex) { Vault.Log("İzleme hatası: " + ex.Message); }
        finally { gate.Release(); }
    }

    void Act_Click(object s, RoutedEventArgs e)
    {
        if (Grid1.SelectedItem is not Finding x || !File.Exists(x.FilePath)) return;
        if (MessageBox.Show($"{x.FilePath}\n{x.Reason}\n\nKarantinaya alınsın mı?", "Onay", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
        try { Vault.Quarantine(x.FilePath, x.Reason); results[results.IndexOf(x)] = x with { Action = "Karantinaya alındı" }; }
        catch (Exception ex) { MessageBox.Show(ex.Message); }
        Refresh();
    }

    void Quarantine_Click(object s, RoutedEventArgs e) { Grid1.ItemsSource = Vault.Items(); RestoreBtn.IsEnabled = DeleteBtn.IsEnabled = true; }
    void Restore_Click(object s, RoutedEventArgs e) => OnItem("Geri yüklensin mi? Dosya zararlı olabilir.", q => Vault.Restore(q));
    void Delete_Click(object s, RoutedEventArgs e) => OnItem("Kalıcı olarak silinsin mi?", q => Vault.Remove(q));
    void OnItem(string question, Action<QItem> act)
    {
        if (Grid1.SelectedItem is not QItem q || MessageBox.Show($"{q.Original}\n\n{question}", "Onay", MessageBoxButton.YesNo) != MessageBoxResult.Yes) return;
        try { act(q); } catch (Exception ex) { MessageBox.Show(ex.Message); }
        Quarantine_Click(null, null); Refresh();
    }
    void History_Click(object s, RoutedEventArgs e) { ShowResults(); MessageBox.Show(string.Join("\n", Vault.History().Split('\n').TakeLast(30)), "Geçmiş (son kayıtlar)"); }
    void Center_Click(object s, RoutedEventArgs e) => System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("windowsdefender:") { UseShellExecute = true });
    void Stop_Click(object s, RoutedEventArgs e) => cts?.Cancel();
}
