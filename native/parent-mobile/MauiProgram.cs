using ZXing.Net.Maui.Controls;
using Microsoft.Maui.Hosting;
namespace FamilyGuard.Parent;
public static class MauiProgram {
    public static MauiApp CreateMauiApp() => MauiApp.CreateBuilder().UseMauiApp<ParentApplication>().UseBarcodeReader().Build();
}
public sealed class ParentApplication : Application {
    protected override Window CreateWindow(IActivationState? activationState) => new(new ParentPage());
}

