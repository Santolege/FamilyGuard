using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Media.Imaging;
using FamilyGuard.Core.Ipc;
using FamilyGuard.UI.Ipc;
namespace FamilyGuard.UI;
public partial class ParentWindow : Window {
    public ParentWindow(){InitializeComponent();Loaded+=async (_,_)=>await Refresh();}
    static async Task<string> Call(string command,string? value=null){
        var r=await ServiceIpcClient.SendAsync(new IpcRequest(command,value==null?null:JsonSerializer.Serialize(value)),default);
        return r.DataJson==null?"":JsonSerializer.Deserialize<string>(r.DataJson)??"";
    }
    async Task Refresh(){
        try {
            var name=await Call("PARENT_INFO");bool locked=name.Length>0;
            Who.Text=locked?"Контроль родителей: "+name+". Введите пароль.":"Смартфон родителя ещё не подключён.";
            Password.Visibility=Unlock.Visibility=locked?Visibility.Visible:Visibility.Collapsed;
            Controls.Visibility=locked?Visibility.Collapsed:Visibility.Visible;
            if(!locked && Environment.GetCommandLineArgs().Contains("--pair"))OnPair(this,new RoutedEventArgs());
            Details.Text="Локальная сеть · TLS · TCP 48761";
        }catch(Exception ex){Who.Text=ex.Message;}
    }
    async void OnUnlock(object sender,RoutedEventArgs e){
        try{await Call("PARENT_UNLOCK",Password.Password);Password.Clear();Password.Visibility=Unlock.Visibility=Visibility.Collapsed;Controls.Visibility=Visibility.Visible;}
        catch(Exception ex){Who.Text=ex.Message;}
    }
    async void OnPair(object sender,RoutedEventArgs e){
        try{
            using var identity=System.Security.Principal.WindowsIdentity.GetCurrent();
            if(!new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator)){
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!,"--pair"){UseShellExecute=true,Verb="runas"});
                Close();return;
            }
            var before=await Call("PARENT_INFO");
            var data=await Call("PARENT_INVITE");
            using var qr=QRCoder.QRCodeGenerator.GenerateQrCode(data,QRCoder.QRCodeGenerator.ECCLevel.M);
            using var png=new QRCoder.PngByteQRCode(qr);
            using var input=new MemoryStream(png.GetGraphic(6));
            var bitmap=new BitmapImage();bitmap.BeginInit();bitmap.CacheOption=BitmapCacheOption.OnLoad;bitmap.StreamSource=input;bitmap.EndInit();Qr.Source=bitmap;
            Who.Text="Сканируйте код в приложении родителя. Код действует три минуты.";
            for(int i=0;i<90 && IsVisible && ReferenceEquals(Qr.Source,bitmap);i++){
                await Task.Delay(2000);
                if(!IsVisible || !ReferenceEquals(Qr.Source,bitmap))return;
                var name=await Call("PARENT_INFO");
                if(name!=before){Qr.Source=null;Who.Text="Контроль родителей: "+name;await Task.Delay(1500);if(IsVisible)Close();return;}
            }
            if(ReferenceEquals(Qr.Source,bitmap))Qr.Source=null;
        }catch(Exception ex){Who.Text=ex.Message;}
    }
}
