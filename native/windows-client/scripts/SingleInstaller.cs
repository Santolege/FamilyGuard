using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Windows.Forms;
class Installer {
 [STAThread] static int Main(string[] args) {
  Application.EnableVisualStyles();
  var root = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
  using(var form = new Form { Text="Установка FamilyGuard", Width=580, Height=245, StartPosition=FormStartPosition.CenterScreen }) {
   var label = new Label {Left=20,Top=15,Width=525,Height=72,Text="FamilyGuard — родительский контроль для Windows. Служба ведёт журнал запуска приложений и начинает работу в режиме аудита.\r\n\r\nПапка установки (FamilyGuard или FamilyGuard-имя в Program Files)"};
   var path = new TextBox {Left=20,Top=92,Width=520,Text=Path.Combine(root,"FamilyGuard")};
   var install = new Button {Left=400,Top=140,Width=140,Text="Установить",DialogResult=DialogResult.OK};
   form.Controls.AddRange(new Control[]{label,path,install});
   bool unattended=args.Length==1 && args[0]=="/install-default";
   if(!unattended && form.ShowDialog()!=DialogResult.OK)return 0;
   string stage=Path.Combine(root,"FamilyGuard-Setup-"+Guid.NewGuid().ToString("N"));
   try {
    string target=Path.GetFullPath(path.Text);
    if(!String.Equals(Path.GetDirectoryName(target),root,StringComparison.OrdinalIgnoreCase) || !System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(target),@"^FamilyGuard(?:-[a-zA-Z0-9_-]+)?$"))throw new Exception("Выберите выделенную папку FamilyGuard в Program Files.");
    Directory.CreateDirectory(stage);
    using(var data=Assembly.GetExecutingAssembly().GetManifestResourceStream("package"))
    using(var zip=new ZipArchive(data))zip.ExtractToDirectory(stage);
    string script=Path.Combine(stage,"install-service.ps1");
    var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),"-NoProfile -ExecutionPolicy RemoteSigned -File \""+script+"\" -InstallDir \""+target+"\""){UseShellExecute=false};
    using(var proc=Process.Start(info)){proc.WaitForExit();if(proc.ExitCode!=0)throw new Exception("Установка не завершена. Проверьте наличие предыдущей версии FamilyGuard.");}
    if(!unattended)MessageBox.Show("FamilyGuard установлен в "+target);return 0;
   } catch(Exception ex){if(!unattended)MessageBox.Show(ex.Message,"FamilyGuard");return 1;}
   finally {if(Directory.Exists(stage))Directory.Delete(stage,true);}
  }
 }
}
