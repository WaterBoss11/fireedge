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
    async Task Test(){
        if(Destination("javascript:alert('x')")=="javascript:alert('x')" || Destination("https://name:password@example.org")!=null ||
            Destination("example.com")!="https://example.com/" || Web("file:///C:/"))throw new Exception("URL handling");
        Note("Navigation guard passed");
        await Initialize();
        await WaitFor("document.querySelectorAll('a.tile').length===4");
        Note("New tab ready");
        if (log.EndsWith("reopen.txt")) {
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
        await Core.ExecuteScriptAsync("document.querySelector('#glow').click()");
        Note("Preferences persisted");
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
