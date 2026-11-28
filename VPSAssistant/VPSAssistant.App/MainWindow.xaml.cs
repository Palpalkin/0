using System.Windows;
using VPSAssistant.Core;
namespace VPSAssistant.App;
public partial class MainWindow : Window
{
    private CancellationTokenSource? serverCancellation;
    private readonly ServerProfileStore profileStore = ServerProfileStore.Default();
    public MainWindow()
    {
        InitializeComponent();
        ServerKey.Text = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh", "vps_assistant_ed25519");
        Loaded += LoadProfile;
        ServerAddress.TextChanged += ProfileChanged;
        ServerPort.TextChanged += ProfileChanged;
        ServerUser.TextChanged += ProfileChanged;
        ServerKey.TextChanged += ProfileChanged;
    }
    private void ProfileChanged(object sender, System.Windows.Controls.TextChangedEventArgs e)
    {
        ServerOutput.Clear();
        ServerStatus.Text = "Параметры изменены; требуется новая проверка.";
    }
    private async void LoadProfile(object sender, RoutedEventArgs e)
    {
        try
        {
            var profile = await profileStore.LoadAsync();
            if (profile is null) return;
            ServerAddress.Text = profile.Address;
            ServerPort.Text = profile.Port.ToString();
            ServerUser.Text = profile.User;
            ServerKey.Text = profile.KeyPath;
            ServerStatus.Text = "Сохранённый профиль загружен. Сервер ещё не проверен.";
        }
        catch (Exception ex) { ServerStatus.Text = "Не удалось загрузить профиль: " + ex.Message; }
    }
    private async void SaveProfile_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(ServerPort.Text, out var port)) { MessageBox.Show("Введите числовой SSH-порт."); return; }
        try
        {
            await profileStore.SaveAsync(new ServerProfile(ServerAddress.Text.Trim(), port, ServerUser.Text.Trim(), ServerKey.Text.Trim()));
            MessageBox.Show("Профиль сохранён локально. Закрытый ключ и пароли не копировались.");
        }
        catch (Exception ex) { MessageBox.Show("Не удалось сохранить профиль: " + ex.Message); }
    }
    private void SelectKey_Click(object sender, RoutedEventArgs e)
    {
        if (serverCancellation is not null) return;
        var dialog = new Microsoft.Win32.OpenFileDialog { Title = "Выберите закрытый SSH-ключ", CheckFileExists = true };
        if (dialog.ShowDialog() == true) ServerKey.Text = dialog.FileName;
    }
    private void CancelServer_Click(object sender, RoutedEventArgs e) => serverCancellation?.Cancel();
    private async void CheckServer_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(ServerPort.Text, out int port)) { MessageBox.Show("Введите числовой SSH-порт."); return; }
        var endpoint = new SshEndpoint(ServerAddress.Text.Trim(), port, ServerUser.Text.Trim(), ServerKey.Text.Trim());
        CheckServer.IsEnabled = false;
        ServerAddress.IsEnabled = ServerPort.IsEnabled = ServerUser.IsEnabled = ServerKey.IsEnabled = false;
        CancelServer.IsEnabled = true;
        ServerOutput.Clear();
        ServerStatus.Text = "Проверяется…";
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        serverCancellation = cancellation;
        try
        {
            var candidate = await SshManager.ScanAsync(endpoint, cancellation.Token);
            if (!SshManager.IsPinned(candidate))
            {
                var answer = MessageBox.Show($"Сервер {endpoint.Address}:{endpoint.Port} предъявил ключ Ed25519:\n\n{candidate.Fingerprint}\n\nСравните отпечаток с данными провайдера по независимому каналу. Совпадает?", "Подтверждение ключа сервера", MessageBoxButton.YesNo, MessageBoxImage.Warning);
                cancellation.Token.ThrowIfCancellationRequested();
                if (answer != MessageBoxResult.Yes) { ServerStatus.Text = "Ключ не подтверждён; подключение отменено."; return; }
                SshManager.Pin(candidate);
            }
            ServerOutput.Text = await SshManager.CheckServerAsync(endpoint, candidate, cancellation.Token);
            ServerStatus.Text = $"Проверено: {DateTime.Now:yyyy-MM-dd HH:mm:ss}. Данные на этот момент; автоматического мониторинга пока нет.";
        }
        catch (OperationCanceledException) { ServerStatus.Text = "Проверка отменена или истекло время ожидания."; }
        catch (Exception ex) { ServerStatus.Text = "Ошибка проверки: " + ex.Message; }
        finally { serverCancellation = null; CheckServer.IsEnabled = true; CancelServer.IsEnabled = false; ServerAddress.IsEnabled = ServerPort.IsEnabled = ServerUser.IsEnabled = ServerKey.IsEnabled = true; }
    }
    private void FindClaude_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var path = ClaudeLocator.Find();
            ClaudeStatus.Text = path is null ? "Claude Desktop не найден в известных папках." :
                $"Найден: {path}\nВерсия: {System.Diagnostics.FileVersionInfo.GetVersionInfo(path).FileVersion ?? "неизвестна"}";
        }
        catch (Exception ex) { ClaudeStatus.Text = "Ошибка обнаружения: " + ex.Message; }
    }
    private void LaunchClaude_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var path = ClaudeLocator.Find();
            if (path is null) { ClaudeStatus.Text = "Claude Desktop не найден в известных папках."; return; }
            _ = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path) { UseShellExecute = true })
                ?? throw new InvalidOperationException("ОС не подтвердила запуск приложения.");
            ClaudeStatus.Text = "Обычный запуск выполнен. VPN и маршрут не проверялись.";
        }
        catch (Exception ex) { ClaudeStatus.Text = "Ошибка запуска: " + ex.Message; }
    }
    private async void Check_Click(object sender, RoutedEventArgs e)
    {
        try { Diagnostics.Text = await Task.Run(ComputerDiagnostics.Check); }
        catch (Exception ex) { Diagnostics.Text = "Ошибка проверки: " + ex.Message; }
    }
    private async void CreateKey_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show("Закрытый ключ будет создан БЕЗ парольной фразы. Продолжить?", "Подтверждение", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
        CreateKey.IsEnabled = false;
        try { using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30)); PublicKey.Text = await SshKeyManager.CreateUnencryptedAsync(timeout.Token); }
        catch (Exception ex) { MessageBox.Show(ex.Message, "Ключ не создан", MessageBoxButton.OK, MessageBoxImage.Error); }
        finally { CreateKey.IsEnabled = true; }
    }
    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(PublicKey.Text)) { MessageBox.Show("Сначала создайте ключ."); return; }
        try { Clipboard.SetText(PublicKey.Text.Trim()); } catch (Exception ex) { MessageBox.Show("Не удалось скопировать: " + ex.Message); }
    }
}
