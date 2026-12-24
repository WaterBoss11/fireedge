using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net.Http;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

// A regular FoxEdge tab is never relabelled or routed through a local proxy.
// The optional component owns its entire browser window, profile and updates.
internal static class TorPackage {
    internal const string Version="16.0.4";
    internal const string Package="https://dist.torproject.org/torbrowser/16.0.4/tor-browser-windows-x86_64-portable-16.0.4.exe";
    const string Feed="https://aus1.torproject.org/torbrowser/update_3/release/download-windows-x86_64.json";
    const string Digest="ef457b65ffcaeff5f5b54ca8e9c0feaf69e225dc1c571f508c6bf31472982578";
    [DataContract]
    sealed class Release {
        [DataMember] public string binary {get;set;}
        [DataMember] public string version {get;set;}
    }

    internal static string Folder(string root) {return Path.Combine(root,"Tor Browser");}
    static void CheckPath(string path) {
        if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)
            throw new IOException("Linked component paths are unsupported.");
    }
    internal static ProcessStartInfo Window(string root) {
        string home=Folder(root);
        string browser=Path.Combine(home,"Browser");
        string exe=Path.Combine(browser,"firefox.exe");
        string tor=Path.Combine(browser,@"TorBrowser\Tor\tor.exe");
        foreach(var path in new[]{root,home,browser,exe,Path.Combine(browser,"TorBrowser"),
                                   Path.GetDirectoryName(tor),tor}) CheckPath(path);
        if(FileVersionInfo.GetVersionInfo(exe).ProductName!="Tor Browser")
            throw new InvalidDataException("Unexpected browser.");
        return new ProcessStartInfo(exe){WorkingDirectory=browser,UseShellExecute=false,Arguments=""};
    }
    internal static void CheckFile(Stream input) {
        using(var sha=SHA256.Create()){
            string sum=BitConverter.ToString(sha.ComputeHash(input)).Replace("-","");
            if(!String.Equals(sum,Digest,StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("The Tor Browser download did not match the tested package.");
        }
    }
    internal static async Task Install(string root,Action<string> progress,CancellationToken cancel) {
        Directory.CreateDirectory(root);
        CheckPath(root);
        var home=Folder(root);
        if(Directory.Exists(home) || File.Exists(home))throw new IOException("Existing installation.");
        string temp=Path.Combine(root,"setup-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        string file=Path.Combine(temp,"tor-browser-setup.exe");
        try {
            using(var client=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false})){
                client.Timeout=TimeSpan.FromMinutes(5);
                client.MaxResponseContentBufferSize=16384;
                using(var meta=await client.GetAsync(Feed,cancel)){
                    meta.EnsureSuccessStatusCode();
                    var release=(Release)new DataContractJsonSerializer(typeof(Release)).ReadObject(await meta.Content.ReadAsStreamAsync());
                    if(release==null || release.version!=Version || release.binary!=Package)
                        throw new InvalidDataException("Tor Browser has changed. Get a newer FoxEdge preview before installing.");
                }
                progress("Downloading Tor Browser...");
                using(var response=await client.GetAsync(Package,HttpCompletionOption.ResponseHeadersRead,cancel))
                using(var data=await response.EnsureSuccessStatusCode().Content.ReadAsStreamAsync())
                using(var output=new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.None,65536,true)){
                    byte[] buffer=new byte[65536];
                    int n,last=0;
                    while((n=await data.ReadAsync(buffer,0,buffer.Length,cancel))>0) {
                        if(output.Length+n>160L*1024*1024)throw new InvalidDataException("Unexpected download size.");
                        await output.WriteAsync(buffer,0,n,cancel);
                        int mb=(int)(output.Length/1000000);
                        if(mb>last){progress("Downloading Tor Browser... "+mb+" MB");last=mb;}
                    }
                }
            }
            progress("Verifying Tor Browser...");
            using(var input=File.Open(file,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                await Task.Run(()=>CheckFile(input),cancel);
                cancel.ThrowIfCancellationRequested();
                if(Directory.Exists(home) || File.Exists(home))throw new IOException("Existing installation.");
                progress("Installing Tor Browser...");
                // The user explicitly chose Install & open. Use a fixed per-user
                // destination, never a URL or arguments supplied by a web page.
                var info=new ProcessStartInfo(file,"/S /D="+home){WorkingDirectory=temp,UseShellExecute=false};
                using(var setup=Process.Start(info)){
                    if(setup==null || !await Task.Run(()=>setup.WaitForExit(120000)) || setup.ExitCode!=0)
                        throw new IOException("Installation failed.");
                }
            }
            Window(root);
        } finally {
            try {File.Delete(file); Directory.Delete(temp,false);} catch(IOException){} catch(UnauthorizedAccessException){}
        }
    }
}

internal sealed class TorWindow : Form {
    readonly string root;
    readonly Button open=new Button(),cancel=new Button();
    readonly Label status=new Label();
    CancellationTokenSource pending;
    bool installing;
    internal TorWindow(string folder){
        root=folder;
        bool exists=Directory.Exists(TorPackage.Folder(root));
        Text="FoxEdge Preview   /   Tor Browser";
        FormBorderStyle=FormBorderStyle.FixedDialog; ShowInTaskbar=false;
        StartPosition=FormStartPosition.CenterParent; MaximizeBox=false; MinimizeBox=false;
        Font=new Font("Segoe UI",10); AutoScaleDimensions=new SizeF(96,96); AutoScaleMode=AutoScaleMode.Dpi;
        BackColor=Color.FromArgb(20,19,24); ForeColor=Color.White; ClientSize=new Size(520,334);
        var title=new Label{Text="New Tor window",Font=new Font("Segoe UI",16,FontStyle.Bold)};
        title.SetBounds(22,14,470,40); Controls.Add(title);
        var info=new Label{Text="Use .onion sites in the Tor Browser window after it connects. Regular FoxEdge tabs and other apps still use their normal connection. No tabs, sign-ins or links are transferred."};
        info.SetBounds(24,62,470,75); Controls.Add(info);
        var detail=new Label{ForeColor=Color.FromArgb(209,204,220),Text=exists?
            "Keep Tor Browser updated using its own update prompts. Choose Safest in its security settings for stronger restrictions.":
            "This will contact the Tor Project over your normal connection and install Tor Browser "+TorPackage.Version+" (about 127 MB) in your local FoxEdge Preview folder. No admin rights needed."};
        detail.SetBounds(24,142,470,78); Controls.Add(detail);
        status.ForeColor=Color.FromArgb(223,194,255); status.SetBounds(24,222,470,52); Controls.Add(status);
        open.Text=exists?"Open Tor Browser":"Install && open"; open.FlatStyle=FlatStyle.Flat;
        open.ForeColor=Color.Black; open.BackColor=Color.FromArgb(205,174,255);
        open.SetBounds(24,277,205,37); open.Click+=Start; Controls.Add(open);
        cancel.Text="Cancel"; cancel.FlatStyle=FlatStyle.Flat; cancel.SetBounds(384,277,110,37);
        cancel.Click+=delegate{Close();}; Controls.Add(cancel); CancelButton=cancel;
        FormClosing+=delegate(object s,FormClosingEventArgs e){
            if(pending==null || e.CloseReason!=CloseReason.UserClosing)return;
            e.Cancel=true;
            if(!installing)pending.Cancel();
        };
    }
    async void Start(object sender,EventArgs args){
        if(pending!=null)return;
        open.Enabled=false;
        pending=new CancellationTokenSource(TimeSpan.FromMinutes(6));
        bool done=false;
        try{
            if(!Directory.Exists(TorPackage.Folder(root))){
                if(open.Text=="Open Tor Browser")throw new IOException("Component missing.");
                status.Text="Checking the current Tor Browser version...";
                await TorPackage.Install(root,delegate(string msg){
                    status.Text=msg;
                    if(msg.StartsWith("Installing",StringComparison.Ordinal)){installing=true;cancel.Enabled=false;}
                },pending.Token);
            }
            using(var browser=Process.Start(TorPackage.Window(root))){
                if(browser==null)throw new IOException("No browser process.");
            }
            done=true;
        }catch(OperationCanceledException){status.Text="Download cancelled or timed out.";}
        catch(InvalidDataException ex){status.Text=ex.Message;}
        catch(Exception){status.Text="Tor Browser could not start. Check your connection and installation. No regular tab was opened.";}
        finally{
            pending.Dispose(); pending=null; installing=false;
            cancel.Enabled=true; cancel.Text="Close";
        }
        if(done){DialogResult=DialogResult.OK;Close();}
    }
}
