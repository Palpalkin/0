using System.Windows;
using VPSAssistant.Core;
namespace VPSAssistant.App;
public partial class MainWindow : Window
{
    public MainWindow() { InitializeComponent(); }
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
