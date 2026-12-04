using Android.App;
using Android.Runtime;
using Android.OS;
using Android.Content.PM;
namespace FamilyGuard.Parent;
[Activity(Theme="@style/Maui.SplashTheme", MainLauncher=true, Exported=true,
    ConfigurationChanges=ConfigChanges.ScreenSize | ConfigChanges.Orientation | ConfigChanges.UiMode | ConfigChanges.ScreenLayout | ConfigChanges.SmallestScreenSize | ConfigChanges.Density)]
public sealed class MainActivity : MauiAppCompatActivity { }
[Application]
public sealed class MainApplication(IntPtr handle, JniHandleOwnership ownership) : MauiApplication(handle, ownership) {
    protected override MauiApp CreateMauiApp() => MauiProgram.CreateMauiApp();
}
