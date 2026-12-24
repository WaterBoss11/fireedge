using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

// Checks fetch public metadata only. Installation requires the native Update & restart button.
internal sealed class Updates : IDisposable {
    const string Api="https://api.github.com/repos/WaterBoss11/fireedge/releases/latest";
    const string Downloads="https://github.com/WaterBoss11/fireedge/releases/download/v";
    internal static readonly Version Current=new Version(typeof(Updates).Assembly.GetName().Version.ToString(3));
    [DataContract] sealed class Asset {
        [DataMember(IsRequired=true)] public string name {get;set;}
        [DataMember(IsRequired=true)] public string state {get;set;}
        [DataMember(IsRequired=true)] public string digest {get;set;}
        [DataMember(IsRequired=true)] public string browser_download_url {get;set;}
    }
    [DataContract] sealed class Entry {
        [DataMember(IsRequired=true)] public string tag_name {get;set;}
        [DataMember(IsRequired=true)] public bool draft {get;set;}
        [DataMember(IsRequired=true)] public bool prerelease {get;set;}
        [DataMember(IsRequired=true)] public Asset[] assets {get;set;}
    }
    internal sealed class Release {
        internal readonly Version Number;
        internal readonly string Hash;
        internal string Url {get{return Downloads+Number+"/FoxEdge-Setup.exe";}}
        internal Release(Version number,string hash){Number=number;Hash=hash;}
        internal bool Matches(Stream stream){
            using(var sha=SHA256.Create()){
                return String.Equals(BitConverter.ToString(sha.ComputeHash(stream)).Replace("-",""),Hash,StringComparison.OrdinalIgnoreCase);
            }
        }
    }
    internal static Release Parse(Stream json){
        var e=(Entry)new DataContractJsonSerializer(typeof(Entry)).ReadObject(json);
        Version version;
        if(e==null || e.draft || e.prerelease || e.assets==null || e.tag_name==null ||
           !Regex.IsMatch(e.tag_name,@"\Av[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}\z") ||
           !Version.TryParse(e.tag_name.Substring(1),out version) || "v"+version!=e.tag_name)
            throw new InvalidDataException();
        var asset=e.assets.Single(a=>a.name=="FoxEdge-Setup.exe");
        if(asset.state!="uploaded" || asset.digest==null ||
           !Regex.IsMatch(asset.digest,@"\Asha256:[a-f0-9]{64}\z"))throw new InvalidDataException();
        var result=new Release(version,asset.digest.Substring(7));
        if(asset.browser_download_url!=result.Url)throw new InvalidDataException();
        return result;
    }
    internal static async Task<Release> Latest(CancellationToken token){
        using(var http=new HttpClient(new HttpClientHandler{AllowAutoRedirect=false,UseCookies=false})){
            http.Timeout=TimeSpan.FromSeconds(15);
            http.MaxResponseContentBufferSize=512*1024;
            http.DefaultRequestHeaders.UserAgent.ParseAdd("FoxEdge-Update-Check");
            http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
            using(var response=await http.GetAsync(Api,token)){
                response.EnsureSuccessStatusCode();
                using(var stream=await response.Content.ReadAsStreamAsync())return Parse(stream);
            }
        }
    }
    readonly string marker,off;
    internal readonly string UpdateRoot;
    internal bool NeedsChoice {get;private set;}
    readonly System.Windows.Forms.Timer clock=new System.Windows.Forms.Timer();
    readonly Func<CancellationToken,Task<Release>> fetch;
    CancellationTokenSource pending;
    bool disposed;
    internal event Action Changed;
    internal bool Automatic {get{return !NeedsChoice && !File.Exists(off);}}
    internal bool Checking {get{return pending!=null;}}
    internal Release Available {get;private set;}
    internal string Status {get;private set;}
    internal Updates(string profile,Func<CancellationToken,Task<Release>> request){
        marker=Path.Combine(profile,"check-github-updates.enabled");
        off=Path.Combine(profile,"check-github-updates.disabled");
        UpdateRoot=Path.Combine(Path.GetDirectoryName(profile),"UpdateCache");
        // 1.4.0 saved a marker only for "on". Ask before networking on
        // upgrades where the old setting could be an explicit opt-out.
        NeedsChoice=Directory.Exists(profile) && !File.Exists(marker) && !File.Exists(off);
        fetch=request;
        Status="Installed version "+Current;
        clock.Interval=30*60*1000;
        clock.Tick+=async delegate{if(Automatic)await Check();else clock.Stop();};
    }
    internal async void Start(){
        if(disposed || !Automatic)return;
        try{Remember(true);}catch(IOException){return;}catch(UnauthorizedAccessException){return;}
        clock.Start();
        await Check();
    }
    void Remember(bool enabled){
        Directory.CreateDirectory(Path.GetDirectoryName(marker));
        string keep=enabled?marker:off;
        if(!File.Exists(keep))using(File.Open(keep,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
        File.Delete(enabled?off:marker);
        NeedsChoice=false;
    }
    internal void SetAutomatic(bool enabled){
        Remember(enabled);
        if(enabled){
            Start();
        }else{
            clock.Stop();
            if(pending!=null)pending.Cancel();
            Status="Automatic checks are off.";
            Refresh();
        }
    }
    void Refresh(){if(!disposed && Changed!=null)Changed();}
    internal async Task Check(){
        if(disposed || Checking)return;
        using(var cancel=new CancellationTokenSource()){
            pending=cancel;
            Status="Checking GitHub...";
            Refresh();
            try{
                var release=await fetch(cancel.Token);
                if(disposed || cancel.IsCancellationRequested)return;
                Available=release.Number>Current?release:null;
                Status=Available==null?"FoxEdge "+Current+" is up to date.":"Version "+Available.Number+" is available.";
            }catch(Exception){
                if(!cancel.IsCancellationRequested){Available=null;Status="Unable to check GitHub. Try again later.";}
            }finally{pending=null;Refresh();}
        }
    }
    public void Dispose(){
        disposed=true;
        clock.Dispose();
        if(pending!=null)pending.Cancel();
    }
}

internal sealed class UpdateWindow : Form {
    readonly Updates updates;
    readonly CheckBox automatic=new CheckBox();
    readonly Label status=new Label();
    readonly Button check=new Button(),install=new Button(),close=new Button();
    CancellationTokenSource transfer;
    bool launching;
    bool syncing;
    internal UpdateWindow(Updates service){
        updates=service;
        Text="FoxEdge   /   Updates";
        FormBorderStyle=FormBorderStyle.FixedDialog; StartPosition=FormStartPosition.CenterParent;
        ShowInTaskbar=false; MaximizeBox=false; MinimizeBox=false;
        Font=new Font("Segoe UI",10); AutoScaleDimensions=new SizeF(96,96); AutoScaleMode=AutoScaleMode.Dpi;
        BackColor=Color.FromArgb(20,19,24); ForeColor=Color.White; ClientSize=new Size(534,387);
        Add(new Label{Text="FoxEdge "+Updates.Current,Font=new Font("Segoe UI",16,FontStyle.Bold)},22,17,486,42);
        automatic.Text="Check GitHub at startup and every 30 minutes while open";
        automatic.Checked=updates.Automatic;
        Add(automatic,24,64,490,30);
        Add(new Label{Text="Checks use your normal connection, even with a Tor window open. GitHub sees your IP. FoxEdge sends no account or device ID.",ForeColor=Color.LightGray},24,100,485,54);
        status.ForeColor=Color.FromArgb(255,172,114);
        Add(status,24,162,488,30);
        Make(check,"Check now",24,200,161);
        Make(install,"Update && restart",197,200,312);
        install.BackColor=Color.FromArgb(255,163,108);
        install.ForeColor=Color.Black;
        Add(new Label{Text="Save your work first. Updating closes all FoxEdge tabs and may interrupt downloads. FoxEdge verifies the download and opens setup. Windows may ask for approval because setup is unsigned.",ForeColor=Color.LightGray},24,250,485,82);
        Make(close,"Close",390,338,119);
        close.Click+=delegate{Close();}; CancelButton=close;
        FormClosing+=delegate(object sender,FormClosingEventArgs args){
            if(transfer==null || args.CloseReason!=CloseReason.UserClosing)return;
            args.Cancel=true;
            if(!launching)transfer.Cancel();
        };
        automatic.CheckedChanged+=delegate{
            if(syncing)return;
            try{updates.SetAutomatic(automatic.Checked);}
            catch(Exception){
                syncing=true;automatic.Checked=updates.Automatic;syncing=false;
                MessageBox.Show(this,"Could not save your update preference.","FoxEdge");
            }
        };
        check.Click+=async delegate{await updates.Check();};
        install.Click+=Install;
        updates.Changed+=Display;
        Disposed+=delegate{updates.Changed-=Display;};
        Display();
    }
    void Add(Control c,int x,int y,int width,int height){c.SetBounds(x,y,width,height);Controls.Add(c);}
    void Make(Button b,string text,int x,int y,int width){
        b.Text=text;b.FlatStyle=FlatStyle.Flat;b.FlatAppearance.BorderSize=0;
        b.BackColor=Color.FromArgb(54,51,64); Add(b,x,y,width,35);
    }
    void Display(){
        if(transfer!=null)return;
        check.Enabled=!updates.Checking;
        install.Enabled=check.Enabled && updates.Available!=null;
        install.BackColor=install.Enabled?Color.FromArgb(255,163,108):Color.FromArgb(63,60,69);
        install.ForeColor=install.Enabled?Color.Black:Color.LightGray;
        status.Text=updates.Status;
    }
    async void Install(object sender,EventArgs args){
        var item=updates.Available;
        if(transfer!=null || updates.Checking || item==null)return;
        transfer=new CancellationTokenSource(TimeSpan.FromMinutes(2));
        automatic.Enabled=check.Enabled=install.Enabled=false;
        close.Text="Cancel";
        bool started=false;
        string message="Update stopped. Your current version is still installed.";
        try{
            status.Text="Downloading and verifying FoxEdge "+item.Number+"...";
            using(var package=new UpdatePackage(item,Updates.Current,updates.UpdateRoot)){
                await package.Download(transfer.Token);
                transfer.Token.ThrowIfCancellationRequested();
                if(IsDisposed || Disposing)return;
                if(updates.Available==null || updates.Available.Hash!=item.Hash || updates.Available.Number!=item.Number)
                    throw new InvalidDataException("The release has changed.");
                launching=true;
                close.Enabled=false;
                status.Text="Opening Windows setup...";
                status.Refresh();
                package.StartInstaller();
                started=true;
            }
        }catch(OperationCanceledException){message="Download cancelled or timed out.";}
        catch(InvalidDataException){message="Update could not be verified. Nothing was installed.";}
        catch(System.ComponentModel.Win32Exception){message="Windows stopped the update. FoxEdge is still open.";}
        catch(System.Runtime.InteropServices.COMException){message="Windows could not approve this update.";}
        catch(Exception){message="Update failed. Check your connection and try again.";}
        finally{
            transfer.Dispose();transfer=null;launching=false;
            if(!IsDisposed){
                automatic.Enabled=close.Enabled=true;
                close.Text="Close";
                Display();
                status.Text=message;
            }
        }
        if(started && !IsDisposed){DialogResult=DialogResult.OK;Close();}
    }
}
