using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows.Forms;
using Kind=ChromeImport.Kind;
using Batch=ChromeImport.Batch;

[assembly: System.Reflection.AssemblyProduct("FoxEdge Labs")]
[assembly: System.Reflection.AssemblyTitle("FoxEdge Labs Library")]
[assembly: System.Reflection.AssemblyFileVersion("2.0.0.1")]
[assembly: System.Reflection.AssemblyInformationalVersion("2.0.0.1")]

// Native file pickers and password review stay outside Chromium. The pipe returns
// counts, never credentials, file paths or lists of visited URLs.
static class Library {
    [STAThread]
    static int Main(string[] args) {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        // Reject any URL or extra argument before opening the profile or import pipe.
        if(args.Length!=1 || (args[0]!="tor" && args[0]!="tor-start" && args[0]!="library" && args[0]!="wizard"))return 2;
#if STORE
        const string directory="FoxEdge Labs Store";
#else
        const string directory="FoxEdge Labs";
#endif
        string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),directory);
        Directory.CreateDirectory(root);
#if !STORE
        if(args[0]=="tor" || args[0]=="tor-start"){
            using(var window=new TorWindow(root)){
                if(args[0]=="tor-start")AddStartupControls(window,root);
                window.ShowInTaskbar=true;
                window.StartPosition=FormStartPosition.CenterScreen;
                window.ShowDialog();
            }
            return 0;
        }
#else
        if(args[0]=="tor" || args[0]=="tor-start")return 2;
#endif
        Console.SetOut(new StreamWriter(Console.OpenStandardOutput(),new UTF8Encoding(false)){AutoFlush=true});
        Console.SetIn(new StreamReader(Console.OpenStandardInput(),Encoding.UTF8));
        string file=Path.Combine(root,"Library.dpapi");
        try {
            using(var lease=new FileStream(file+".lock",FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None)){
                var all=ChromeImport.Load(file);
                if(args.Length==1 && args[0]=="library"){
                    LoginClipboard.Standalone=true;
                    using(var view=new ImportWindow(file,all)) {
                        if(view.ShowDialog()==DialogResult.OK) Console.WriteLine(view.Destination);
                    }
                    return 0;
                }
                if(args.Length!=1 || args[0]!="wizard")return 2;
                var pending=new Dictionary<Kind,Batch>();
                string line;
                while((line=Console.ReadLine())!=null){
                    try{
                        var parts=line.Split(' ');
                        if(parts[0]=="commit"){
                            var keys=pending.Keys.Select(key=>key.ToString()).ToArray();
                            if(keys.Length==0 || keys.Length!=parts.Length-1 || keys.Except(parts.Skip(1)).Any())
                                throw new InvalidDataException();
                            var next=all.Concat(pending.Values.SelectMany(b=>b.Items)).ToList();
                            if(next.Count>100000 || next.Count==all.Count)throw new InvalidDataException();
                            ChromeImport.Save(file,next);
                            Console.WriteLine("saved");
                            return 0;
                        }
                        Kind k;
                        if(parts.Length!=2 || !Enum.TryParse(parts[1],out k) || !Enum.IsDefined(typeof(Kind),k))
                            throw new InvalidDataException();
                        if(parts[0]=="drop"){pending.Remove(k);Console.WriteLine("removed");continue;}
                        if(parts[0]!="pick")throw new InvalidDataException();
                        using(var choose=new OpenFileDialog{Title="FoxEdge Labs / "+k,RestoreDirectory=true,
                            Filter=k==Kind.Passwords?"Passwords (*.csv)|*.csv":k==Kind.History?
                                "Chrome Takeout history (*.json)|*.json":"Bookmarks (*.html)|*.html;*.htm"}){
                            if(choose.ShowDialog()!=DialogResult.OK){Console.WriteLine("cancel");continue;}
                            var b=ChromeImport.Parse(choose.FileName,all);
                            if(b.Type!=k)throw new InvalidDataException();
                            pending[k]=b;
                            Console.WriteLine("{0} {1} {2} {3}",b.Items.Count,b.Duplicates,b.Conflicts,b.Invalid);
                        }
                    }catch(Exception){Console.WriteLine("error");}
                }
            }
            return 0;
        }catch(Exception){return 1;}
        finally{
            if(LoginClipboard.Pending){
                try{Console.WriteLine("clipboard-pending");}
                catch(IOException){} // The main window may already have closed.
                finally{LoginClipboard.FinishStandalone();}
            }
        }
    }
#if !STORE
    static void AddStartupControls(TorWindow window,string root){
        window.Text="FoxEdge Labs / Tor Browser only";
        int top=window.ClientSize.Height;
        window.ClientSize=new System.Drawing.Size(window.ClientSize.Width,top+100);
        var note=new Label{Text="Regular tabs stay closed. Links sent by other apps are discarded."};
        note.SetBounds(24,top,470,43);
        window.Controls.Add(note);
        var reset=new Button{Text="Restore regular startup..."};
        reset.SetBounds(24,top+45,250,36);
        window.Controls.Add(reset);
        // Do not reset while setup is busy.
        foreach(Control control in window.Controls){
            var action=control as Button;
            if(action==null)continue;
            // Standard Windows buttons expose names and actions to screen readers.
            action.FlatStyle=FlatStyle.System;
            action.AccessibleRole=AccessibleRole.PushButton;
            action.AccessibleName=action.Text.Replace("&&","and");
            action.Name=action==reset?"restoreStartup":action==window.CancelButton?"cancelTor":"openTor";
            if(action==reset || action==window.CancelButton)continue;
            action.EnabledChanged+=delegate{reset.Enabled=action.Enabled;};
        }
        reset.Click+=delegate{
            if(MessageBox.Show(window,"The next launch can open websites over your normal connection. Switch back and close this dialog?",
                "Restore regular startup",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
            try{File.Delete(Path.Combine(root,"tor-start.on"));}
            catch(Exception){MessageBox.Show(window,"Could not restore regular startup. This window will stay open.");return;}
            window.Close();
        };
    }
#endif
}
