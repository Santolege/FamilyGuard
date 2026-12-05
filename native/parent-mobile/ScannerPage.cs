using ZXing.Net.Maui;
using ZXing.Net.Maui.Controls;
namespace FamilyGuard.Parent;

internal sealed class ScannerPage : ContentPage {
    private readonly TaskCompletionSource<string?> completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CameraBarcodeReaderView camera = new() {
        Options = new BarcodeReaderOptions { Formats = BarcodeFormats.TwoDimensional, AutoRotate = true }
    };
    private string? code;
    private bool closing;
    public Task<string?> Result => completion.Task;
    public ScannerPage() {
        var cancel = new Button { Text = "Отмена" };
        var layout = new Grid { RowDefinitions = { new RowDefinition(GridLength.Star), new RowDefinition(GridLength.Auto) } };
        layout.Add(camera); layout.Add(cancel,0,1); Content = layout;
        cancel.Clicked += async (_,_) => await Close(null);
        camera.BarcodesDetected += (_,e) => {
            var match = e.Results.Select(r => r.Value).FirstOrDefault(s => s?.StartsWith("FG2|",StringComparison.Ordinal) == true);
            if (match != null) MainThread.BeginInvokeOnMainThread(async () => await Close(match));
        };
    }
    private async Task Close(string? value) {
        if (closing) return;
        closing = true; code = value; camera.IsDetecting = false;
        await Navigation.PopModalAsync();
    }
    protected override void OnDisappearing() {
        base.OnDisappearing(); camera.IsDetecting = false; completion.TrySetResult(code);
    }
}

