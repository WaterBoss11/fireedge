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

// Public release metadata only. No executable is downloaded or run by the checker.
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
    readonly string marker;
    readonly System.Windows.Forms.Timer clock=new System.Windows.Forms.Timer();
    readonly Func<CancellationToken,Task<Release>> fetch;
    CancellationTokenSource pending;
    bool disposed;
    internal event Action Changed;
    internal bool Automatic {get{return File.Exists(marker);}}
    internal bool Checking {get{return pending!=null;}}
    internal Release Available {get;private set;}
    internal string Status {get;private set;}
    internal Updates(string profile,Func<CancellationToken,Task<Release>> request){
        marker=Path.Combine(profile,"check-github-updates.enabled");
        fetch=request;
        Status="Installed version "+Current;
        clock.Interval=30*60*1000;
        clock.Tick+=async delegate{if(Automatic)await Check();else clock.Stop();};
    }
    internal async void Start(){
        if(disposed || !Automatic)return;
        clock.Start();
        await Check();
    }
    internal void SetAutomatic(bool enabled){
        if(enabled){
            if(!Automatic)using(File.Open(marker,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
            Start();
        }else{
            File.Delete(marker);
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
    readonly Button check=new Button(),get=new Button(),verify=new Button();
    bool syncing;
    internal UpdateWindow(Updates service){
        updates=service;
        Text="FoxEdge   /   Updates";
        FormBorderStyle=FormBorderStyle.FixedDialog; StartPosition=FormStartPosition.CenterParent;
        ShowInTaskbar=false; MaximizeBox=false; MinimizeBox=false;
        Font=new Font("Segoe UI",10); AutoScaleDimensions=new SizeF(96,96); AutoScaleMode=AutoScaleMode.Dpi;
        BackColor=Color.FromArgb(20,19,24); ForeColor=Color.White; ClientSize=new Size(534,352);
        Add(new Label{Text="FoxEdge "+Updates.Current,Font=new Font("Segoe UI",16,FontStyle.Bold)},22,17,486,42);
        automatic.Text="Check GitHub at startup and every 30 minutes while open";
        automatic.Checked=updates.Automatic;
        Add(automatic,24,64,490,30);
        Add(new Label{Text="Checks use your normal connection, even with a Tor window open. GitHub sees your IP. FoxEdge sends no account or device ID.",ForeColor=Color.LightGray},24,100,485,54);
        status.ForeColor=Color.FromArgb(255,172,114);
        Add(status,24,162,488,30);
        Make(check,"Check now",24,200,139);
        Make(get,"Download",174,200,153);
        Make(verify,"Verify file...",338,200,171);
        Add(new Label{Text="Download opens GitHub in your default browser. Verify the file here, close FoxEdge, then run the installer yourself.",ForeColor=Color.LightGray},24,250,485,54);
        var close=new Button(); Make(close,"Close",408,305,101);
        close.Click+=delegate{Close();}; CancelButton=close;
        automatic.CheckedChanged+=delegate{
            if(syncing)return;
            try{updates.SetAutomatic(automatic.Checked);}
            catch(Exception){
                syncing=true;automatic.Checked=updates.Automatic;syncing=false;
                MessageBox.Show(this,"Could not save your update preference.","FoxEdge");
            }
        };
        check.Click+=async delegate{await updates.Check();};
        get.Click+=delegate{
            var item=updates.Available;
            if(item==null)return;
            try{using(var p=Process.Start(new ProcessStartInfo(item.Url){UseShellExecute=true})){}}
            catch(Exception){MessageBox.Show(this,"Could not open the GitHub download in your default browser.","FoxEdge");}
        };
        verify.Click+=delegate{Verify();};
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
        check.Enabled=!updates.Checking;
        get.Enabled=verify.Enabled=check.Enabled && updates.Available!=null;
        status.Text=updates.Status;
    }
    void Verify(){
        var item=updates.Available;
        if(item==null)return;
        using(var picker=new OpenFileDialog{Title="Check downloaded FoxEdge installer",Filter="Windows installer (*.exe)|*.exe",RestoreDirectory=true}){
            if(picker.ShowDialog(this)!=DialogResult.OK)return;
            try{
                using(var stream=File.OpenRead(picker.FileName)){
                    bool match=stream.Length<=64L*1024*1024 && item.Matches(stream);
                    MessageBox.Show(this,match?"SHA-256 matches the GitHub installer for "+item.Number+".":"File does not match GitHub. Do not run it.","FoxEdge");
                }
            }catch(Exception){MessageBox.Show(this,"Could not check this file. Leave it closed.","FoxEdge");}
        }
    }
}
