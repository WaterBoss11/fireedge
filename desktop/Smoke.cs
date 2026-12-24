// Compiled only in the test executable. All web traffic uses an offline media fixture.
using Microsoft.Web.WebView2.Core;
using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

internal sealed partial class Browser {
    static string log;
    static void Note(string line) {File.AppendAllText(log,line+Environment.NewLine);}
    static int Smoke(string[] args) {
        log=args[0];
        int status=1;
        Application.ThreadException+=(s,e)=>{ Note(e.Exception.ToString()); Application.Exit(); };
        try {
            using(var window=new Browser(Path.Combine(Path.GetDirectoryName(log),"isolated-profile"))){
                window.ShowInTaskbar=false;
                window.Opacity=0;
                window.Shown+=async delegate{
                    try{
                        await window.Test();
                        status=0;
                        Note("PASS");
                    } catch(Exception e) {Note(e.ToString());}
                    finally {window.Close();}
                };
                Application.Run(window);
            }
        } catch(Exception e) {Note(e.ToString());}
        return status;
    }
    const string Watch="https://www.youtube.com/watch?v=Abc_def-123";
    void MockNetwork(CoreWebView2 c) {
        c.AddWebResourceRequestedFilter("https://*/*",CoreWebView2WebResourceContext.All);
        c.AddWebResourceRequestedFilter("http://*/*",CoreWebView2WebResourceContext.All);
        c.WebResourceRequested+=(s,e)=>{
            string page="<title>Offline</title>";
            if(e.Request.Uri==Watch) {
                var stream=new MemoryStream();
                using(var w=new BinaryWriter(stream)){
                    int samples=120*8000;
                    w.Write(Encoding.ASCII.GetBytes("RIFF"));w.Write(36+samples);
                    w.Write(Encoding.ASCII.GetBytes("WAVEfmt "));w.Write(16);
                    w.Write((short)1);w.Write((short)1);w.Write(8000);w.Write(8000);
                    w.Write((short)1);w.Write((short)8);
                    w.Write(Encoding.ASCII.GetBytes("data"));w.Write(samples);
                    for(int i=0;i<samples;i++)w.Write((byte)128);
                }
                page="<title>Test video</title><div id='movie_player'><video class='html5-main-video' preload='auto' muted src='data:audio/wav;base64,"+
                    Convert.ToBase64String(stream.ToArray())+"'></video></div>";
            }
            e.Response=env.CreateWebResourceResponse(new MemoryStream(Encoding.UTF8.GetBytes(page)),200,"OK","Content-Type: text/html; charset=UTF-8");
        };
        c.NavigationCompleted+=(s,e)=>Note("Load "+e.IsSuccess+" "+e.WebErrorStatus+" "+c.Source);
    }
    async Task WaitFor(string expression){
        for(int i=0;i<80;i++){
            await Task.Delay(100);
            if(await Core.ExecuteScriptAsync("Boolean("+expression+")")=="true")return;
        }
        throw new Exception("Failed "+expression+" on "+Core.Source+" "+await Core.ExecuteScriptAsync(
            "[document.title,document.hidden,document.body?.innerText.slice(0,90),document.querySelector('video')?.currentTime,document.querySelector('video')?.paused]"));
    }
    void TestPrivacy(bool reopen){
        if(!BrowserKey(Keys.Control|Keys.Oemcomma))throw new Exception("Settings shortcut missing");
        int reads=0;
        using(var dialog=new PrivacySettings(profile,delegate {reads++;return PrivacyFlags();})){
            if(dialog.OptIn!=reopen || dialog.CanCopy || dialog.Results!="" || reads!=0)
                throw new Exception("Privacy preference or automatic check");
            if(!reopen){
                dialog.RunCheck();
                if(reads!=0 || dialog.CanCopy)throw new Exception("Check while disabled");
                dialog.OptIn=true;
                if(reads!=0 || dialog.CanCopy)throw new Exception("Check ran on opt-in");
            }
            dialog.RunCheck();
            const string expected="FoxEdge | Boss AI Check\r\nStrict tracking prevention: On\r\nSite reputation checks required: On\r\nPassword autosave: Off\r\nForm autofill: Off";
            if(reads!=1 || !dialog.CanCopy || dialog.Results!=expected)
                throw new Exception("Unexpected local privacy report");
            dialog.OptIn=false;
            dialog.RunCheck();
            if(reads!=1 || dialog.CanCopy || dialog.Results!="")throw new Exception("Disable did not clear results");
        }
        using(var dialog=new PrivacySettings(profile,()=>new PrivacySettings.Flags{Autosave=true,Autofill=true})){
            if(dialog.OptIn)throw new Exception("Disable did not persist");
            dialog.OptIn=true;
            dialog.RunCheck();
            if(dialog.Results!="FoxEdge | Boss AI Check\r\nStrict tracking prevention: Off\r\nSite reputation checks required: Off\r\nPassword autosave: On\r\nForm autofill: On")
                throw new Exception("Changed settings not reflected");
            dialog.OptIn=!reopen;
        }
        Note("Privacy check passed: opt-in, exact report, disable and preference persistence");
    }
    static Updates.Release ParseUpdate(string value){
        using(var s=new MemoryStream(Encoding.UTF8.GetBytes(value)))return Updates.Parse(s);
    }
    async Task TestUpdates(bool reopen){
        const string json=@"{""tag_name"":""v1.4.3"",""draft"":false,""prerelease"":false,""assets"":[{""name"":""FoxEdge-Setup.exe"",""state"":""uploaded"",""digest"":""sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"",""browser_download_url"":""https://github.com/WaterBoss11/fireedge/releases/download/v1.4.3/FoxEdge-Setup.exe""}]}";
        var next=ParseUpdate(json);
        using(var good=new MemoryStream(Encoding.UTF8.GetBytes("abc")))
        using(var bad=new MemoryStream(Encoding.UTF8.GetBytes("abc!"))){
            if(!next.Matches(good) || next.Matches(bad))throw new Exception("Update checksum");
        }
        foreach(string invalid in new[]{json.Replace("github.com","example.org"),json.Replace("false","true"),
            json.Replace("1.4.3","1.4.3-preview"),json.Replace("sha256:",""),json.Replace("uploaded","incomplete"),
            json.Replace("WaterBoss11","Other"),json.Replace("https:","http:"),json.Replace("Setup.exe","Setup.cmd")}){
            bool rejected=false;
            try{ParseUpdate(invalid);}catch(Exception){rejected=true;}
            if(!rejected)throw new Exception("Invalid update accepted");
        }
        int calls=0;
        string testRoot=Path.Combine(Path.GetDirectoryName(log),"updates-test");
        string fresh=Path.Combine(testRoot,"fresh");
        using(var service=new Updates(fresh,delegate{calls++;return Task.FromResult(next);})){
            if(service.Automatic==reopen || service.NeedsChoice)throw new Exception("Defaults or opt-out persistence");
            using(var prompt=new UpdateWindow(service)){
                if(calls!=0)throw new Exception("Unexpected check on opening settings");
            }
            service.Start();
            if(reopen){
                if(calls!=0)throw new Exception("Disabled check on restart");
                service.SetAutomatic(true);
            }
            if(calls!=1 || service.Available!=next)throw new Exception("New release check");
            service.SetAutomatic(false);
            service.Start();
            if(calls!=1 || service.Automatic)throw new Exception("Automatic checks still running");
            await service.Check();
            if(calls!=2 || service.Automatic)throw new Exception("Manual check changed settings");
        }
        string legacy=Path.Combine(testRoot,"legacy");
        Directory.CreateDirectory(legacy);
        using(var service=new Updates(legacy,delegate{calls++;return Task.FromResult(next);})){
            if(service.NeedsChoice==reopen)throw new Exception("Legacy update choice");
            service.Start();
            if(!reopen){
                if(calls!=2)throw new Exception("Legacy check before user choice");
                service.SetAutomatic(true);
            }
            if(calls!=3 || !service.Automatic)throw new Exception("Remembered check preference");
        }
        foreach(string tag in new[]{"1.3.1","1.4.0","1.4.1","1.4.2"}){
            using(var service=new Updates(profile,delegate{return Task.FromResult(ParseUpdate(json.Replace("1.4.3",tag)));})){
                await service.Check();
                if(service.Available!=null)throw new Exception("Same version or downgrade offered");
            }
        }
        if(!UpdatePackage.AllowedRedirect(new Uri("https://release-assets.githubusercontent.com/github-production-release-asset/1/file")))
            throw new Exception("CDN allowlist");
        foreach(string badUrl in new[]{"http://release-assets.githubusercontent.com/github-production-release-asset/1/file",
            "https://example.invalid/github-production-release-asset/1/file","https://user@release-assets.githubusercontent.com/github-production-release-asset/1/file",
            "https://release-assets.githubusercontent.com/files/1"}){
            if(UpdatePackage.AllowedRedirect(new Uri(badUrl)))throw new Exception("Unexpected download host");
        }
        bool refused=false;
        try{using(var old=new UpdatePackage(next,next.Number,testRoot)){}}
        catch(InvalidDataException){refused=true;}
        if(!refused)throw new Exception("Reinstall accepted");
        using(var invalid=new UpdatePackage(next,Updates.Current,testRoot)){
            try{
                using(var input=new MemoryStream(Encoding.UTF8.GetBytes("wrong")))await invalid.Stage(input,System.Threading.CancellationToken.None);
                throw new Exception("Mismatch accepted");
            }catch(InvalidDataException){}
        }
        using(var invalid=new UpdatePackage(next,Updates.Current,testRoot)){
            try{
                using(var input=new MemoryStream(Encoding.UTF8.GetBytes("abc")))await invalid.Stage(input,System.Threading.CancellationToken.None);
                throw new Exception("Wrong product accepted");
            }catch(InvalidDataException){}
        }
        using(var cancelled=new UpdatePackage(next,Updates.Current,testRoot)){
            try{
                await cancelled.Stage(Stream.Null,new System.Threading.CancellationToken(true));
                throw new Exception("Cancellation ignored");
            }catch(OperationCanceledException){}
            if(File.Exists(cancelled.FileName))throw new Exception("Leftover partial file");
        }
        if(!reopen && !log.Contains("upgrade-check") && Environment.GetEnvironmentVariable("FOXEDGE_UPDATE_TEST")=="1"){
            var remote=await Updates.Latest(System.Threading.CancellationToken.None);
            Note("Verified public GitHub update feed v"+remote.Number);
            using(var package=new UpdatePackage(remote,new Version(1,3,1),testRoot)){
                using(var timeout=new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(50)))
                    await package.Download(timeout.Token);
                package.ApplyWindowsPolicy();
                using(package.OpenChecked()){}
                Note("Verified GitHub download, product, version, SHA-256 and Windows attachment policy");
                File.AppendAllText(package.FileName,"corrupted");
                try{
                    using(package.OpenChecked()){}
                    throw new Exception("Modified file accepted");
                }catch(InvalidDataException){}
            }
        }
        Note("Updates passed: defaults, legacy choice, opt-out, restart, manual, redirect, integrity, cancellation");
    }
    async Task TestTor(){
        if(!BrowserKey(Keys.Control|Keys.Shift|Keys.P))throw new Exception("Tor shortcut");
        if(Web("https://test.onion/") || Destination("x.ONION./")!=null ||
            Destination("test.onion extra")!=null || Destination("https://x.onion")!=null ||
            Destination("example%2Eonion")!=null)throw new Exception("Onion input guard");
        foreach(string blocked in new[]{"example.%6Fnion","example%252e%256fnion","example.on\u200bion",
            "example.ｏｎｉｏｎ","example%EF%BC%8Eonion","example.on\tion","https://example.net/?next=test%2e%6fnion"}){
            if(Destination(blocked)!=null)throw new Exception("Onion search guard");
        }
        if(Destination("onion soup 50% off")!="https://www.google.com/search?q=onion%20soup%2050%25%20off")
            throw new Exception("Normal search changed");
        string temp=Path.Combine(Path.GetDirectoryName(log),"Preview Test");
        bool rejected=false;
        try{using(var bad=new MemoryStream(new byte[]{1,2,3}))TorPackage.CheckFile(bad);}
        catch(InvalidDataException){rejected=true;}
        if(!rejected)throw new Exception("Accepted corrupt package");
        if(!log.EndsWith("reopen.txt")){
            using(var prompt=new TorWindow(temp)){
                if(Directory.Exists(temp))throw new Exception("Setup before consent");
            }
            try{TorPackage.Window(temp);throw new Exception("Missing component accepted");}
            catch(IOException){}
            Note("Onion guard, missing component and corrupt download checks passed");
            if(Environment.GetEnvironmentVariable("FOXEDGE_COMPONENT_TEST")!="1")return;
            await TorPackage.Install(temp,msg=>{if(!msg.EndsWith(" MB"))Note(msg);},System.Threading.CancellationToken.None);
        }
        if(Environment.GetEnvironmentVariable("FOXEDGE_COMPONENT_TEST")!="1")return;
        var info=TorPackage.Window(temp);
        if(info.Arguments!="" || info.UseShellExecute ||
            info.FileName!=Path.Combine(temp,@"Tor Browser\Browser\firefox.exe") ||
            info.WorkingDirectory!=Path.GetDirectoryName(info.FileName))
            throw new Exception("Unexpected Tor launch data");
        if(!log.EndsWith("reopen.txt")){
            using(var launch=System.Diagnostics.Process.Start(info)){
                if(launch==null)throw new Exception("No Tor process");
                bool seen=false;
                for(int i=0;i<110 && !seen;i++){
                    await Task.Delay(300);
                    // Firefox can hand the window over to a child. Match only
                    // the exact binary from this temporary test installation.
                    foreach(var app in System.Diagnostics.Process.GetProcessesByName("firefox")){
                        using(app){
                            try{
                                if(seen || app.MainWindowHandle==IntPtr.Zero ||
                                   !String.Equals(app.MainModule.FileName,info.FileName,StringComparison.OrdinalIgnoreCase))continue;
                                Note("Window for verified installation: "+app.MainWindowTitle);
                                if(app.MainWindowTitle.IndexOf("Tor Browser",StringComparison.OrdinalIgnoreCase)<0)continue;
                            }catch(InvalidOperationException){continue;}
                            catch(System.ComponentModel.Win32Exception){continue;}
                            seen=true;
                            Note("Official Tor Browser window opened without any supplied URL");
                            // Wait for first-run browser initialization before posting WM_CLOSE.
                            await Task.Delay(6500);
                            app.Refresh();
                            if(app.HasExited || app.MainWindowHandle==IntPtr.Zero || !app.Responding)
                                throw new Exception("Tor Browser window did not become ready");
                            Note("Ready: "+app.MainWindowTitle);
                            int liveResult=0;
                            if(Environment.GetEnvironmentVariable("FOXEDGE_LIVE_TEST")=="1"){
                                var script=new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\powershell.exe"),
                                    @"-NoProfile -NonInteractive -STA -File tests\tor-window.ps1 -WindowProcess "+app.Id){
                                    UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true
                                };
                                using(var test=System.Diagnostics.Process.Start(script)){
                                    var reader=test.StandardOutput.ReadToEndAsync();
                                    if(!await Task.Run(()=>test.WaitForExit(235000)))throw new Exception("Live check timeout");
                                    liveResult=test.ExitCode;
                                    string evidence=await reader;
                                    foreach(string line in evidence.Split('\n')){
                                        if(line.StartsWith("Samples=") || line.StartsWith("Tor Project positive") ||
                                           line.StartsWith("Tor check shows") || line.StartsWith("Official Tor Project onion") ||
                                           line.StartsWith("Final host matches") || line.StartsWith("Local fixture reports"))
                                            Note(line.Trim());
                                    }
                                    if(!evidence.Contains("LIVE_CHECK_OK"))liveResult=1;
                                }
                            }
                            for(int attempt=0;attempt<3 && !app.HasExited;attempt++){
                                app.Refresh();
                                if(app.MainWindowHandle!=IntPtr.Zero)app.CloseMainWindow();
                                if(await Task.Run(()=>app.WaitForExit(8000)))break;
                            }
                            if(!app.HasExited)throw new Exception("Tor window did not close");
                            Note("Tor Browser closed normally");
                            if(liveResult!=0)throw new Exception("Live UI checks did not pass");
                        }
                    }
                }
                if(!seen)throw new Exception("No Tor Browser window. Initial process exit: "+(launch.HasExited?launch.ExitCode.ToString():"running"));
            }
        }else{
            Note("Tor component recognized after restart");
            string daemon=Path.Combine(info.WorkingDirectory,@"TorBrowser\Tor\tor.exe");
            File.Move(daemon,daemon+".test");
            try {TorPackage.Window(temp);throw new Exception("Incomplete component accepted");}
            catch(FileNotFoundException){}
            finally {File.Move(daemon+".test",daemon);}
        }
    }
    async Task Test(){
        if(Destination("javascript:alert('x')")=="javascript:alert('x')" || Destination("https://name:password@example.org")!=null ||
            Destination("example.com")!="https://example.com/" || Web("file:///C:/"))throw new Exception("URL handling");
        Note("Navigation guard passed");
        TestImports(Path.GetDirectoryName(log));
        await Initialize();
        await WaitFor("document.querySelectorAll('a.tile').length===4");
        Note("New tab ready");
        TestPrivacy(log.EndsWith("reopen.txt"));
        await TestUpdates(log.EndsWith("reopen.txt"));
        await TestTor();
        if(plus.Right>minimize.Left || exit.Right!=strip.Width || strip.Top!=0 || back.Enabled || next.Enabled)
            throw new Exception("Tab strip and navigation layout");
        if (log.EndsWith("reopen.txt")) {
            await WaitFor("document.documentElement.classList.contains('flat')");
            Note("New tab preferences survived process restart");
            await AddTab(resume);
            await WaitFor("document.querySelector('#resume')?.href.includes('Abc_def-123&t=57s')");
            Note("Saved position survived process restart");
            Navigate(Watch);
            await WaitFor("document.querySelector('video')?.paused && document.querySelector('video').currentTime>=57");
            Note("Paused state survived process restart");
            return;
        }
        await Core.ExecuteScriptAsync("document.querySelector('#tune').click(); document.querySelector('#glow').click();");
        Core.Reload();
        await WaitFor("document.documentElement.classList.contains('flat')");
        Note("Preferences persisted");
        Navigate(resume);
        await WaitFor("document.querySelector('#resume')");
        if(!back.Enabled || next.Enabled)throw new Exception("Back arrow");
        back.PerformClick();
        await WaitFor("document.querySelector('#q')");
        if(!next.Enabled)throw new Exception("Forward arrow");
        next.PerformClick();
        await WaitFor("document.querySelector('#resume')");
        Note("Integrated tab row and history navigation passed");
        Navigate(Watch);
        await WaitFor("document.querySelector('video')?.readyState>=2");
        await Core.ExecuteScriptAsync("var v=document.querySelector('video');v.currentTime=33;v.play();");
        await WaitFor("document.querySelector('video').currentTime>=34");
        Core.Reload();
        await WaitFor("!document.querySelector('video')?.paused && document.querySelector('video')?.currentTime>33.1");
        Note("Playback resumed");
        await Core.ExecuteScriptAsync("document.querySelector('video').currentTime=57;");
        await WaitFor("document.querySelector('video').currentTime>57.1");
        await Core.ExecuteScriptAsync("document.querySelector('video').pause()");
        await Task.Delay(300);
        Core.Reload();
        await WaitFor("document.querySelector('video')?.paused && document.querySelector('video').currentTime>=57");
        Note("Paused position restored");
        await AddTab(resume);
        await WaitFor("document.querySelector('#resume')?.href.includes('Abc_def-123&t=57s')");
        Note("Resume panel read the saved time");
        CloseTab(active);
        if(tabs.Count!=1||Core.Source!=Watch)throw new Exception("Tab switch");
        Navigate(home);
        await WaitFor("document.querySelector('#q')");
        Downloads();
        await Task.Delay(200);
        if(!Core.IsDefaultDownloadDialogOpen)throw new Exception("Downloads panel");
        Downloads();
        Note("Tabs, home and downloads passed");
    }
}
