using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

[assembly: AssemblyTitle("FoxEdge")]
[assembly: AssemblyProduct("FoxEdge")]
[assembly: AssemblyVersion("1.4.2.0")]

internal sealed partial class Browser : Form {
    readonly string pages = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Pages");
    readonly string profile;
    readonly Updates updates;
    readonly Panel body = new Panel(), strip = new TabStrip(), toolbar = new Panel(), track = new Panel();
    readonly TextBox address = new TextBox();
    readonly ToolTip hints = new ToolTip();
    readonly List<WebView2> tabs = new List<WebView2>();
    readonly Color dark = Color.FromArgb(16,15,19), surface = Color.FromArgb(34,32,39),
        accent = Color.FromArgb(255,147,93), ink = Color.FromArgb(242,241,246);
    Button back, next, plus, overflow, minimize, maximize, exit;
    WebView2 active;
    CoreWebView2Environment env;
    string home, resume;
    bool creating;

    [DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
    [DllImport("user32.dll")]
    static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")]
    static extern bool IsZoomed(IntPtr hwnd);

    const int WM_NCHITTEST=0x84, WM_NCCALCSIZE=0x83;
    const int HTTRANSPARENT=-1, HTCAPTION=2, HTTOP=12, HTTOPLEFT=13, HTTOPRIGHT=14;
    sealed class TabStrip : Panel {
        protected override void WndProc(ref Message m) {
            // Pass the empty part of the row to the form. Child buttons keep their own input.
            if(m.Msg==WM_NCHITTEST){m.Result=new IntPtr(HTTRANSPARENT);return;}
            base.WndProc(ref m);
        }
    }
    protected override void WndProc(ref Message m) {
        if(m.Msg==WM_NCCALCSIZE && m.LParam!=IntPtr.Zero){
            // Both forms of NCCALCSIZE start with a RECT. Keep the native resize
            // frame on three sides and reclaim just the caption. A maximized
            // window extends past the work area by the frame thickness.
            int top=Marshal.ReadInt32(m.LParam,4), bottom=Marshal.ReadInt32(m.LParam,12);
            base.WndProc(ref m);
            int inset=IsZoomed(m.HWnd)?Math.Max(0,bottom-Marshal.ReadInt32(m.LParam,12)):0;
            Marshal.WriteInt32(m.LParam,4,top+inset);
            m.Result=IntPtr.Zero;
            return;
        }
        if(m.Msg==WM_NCHITTEST && strip!=null){
            Point p=PointToClient(new Point(unchecked((int)m.LParam.ToInt64())));
            if(p.Y>=0 && p.Y<strip.Height){
                if(!IsZoomed(m.HWnd) && p.Y<ScalePx(5)){
                    int corner=ScalePx(10);
                    m.Result=new IntPtr(p.X<corner?HTTOPLEFT:p.X>=ClientSize.Width-corner?HTTOPRIGHT:HTTOP);
                    return;
                }
                if(p.X>=0 && p.X<ClientSize.Width){
                    m.Result=new IntPtr(HTCAPTION);
                    return;
                }
            }
        }
        base.WndProc(ref m);
    }

#if !SMOKE
    static string setupToken;
    static void ConfirmStartup() {
        if(setupToken==null) return;
        System.Threading.EventWaitHandle ready;
        if(System.Threading.EventWaitHandle.TryOpenExisting(@"Local\FoxEdgeReady-"+setupToken,out ready)) {
            using(ready) ready.Set();
        }
    }
#endif
    [STAThread]
    static int Main(string[] args) {
        SetProcessDPIAware();
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
#if SMOKE
        return Smoke(args);
#else
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "FoxEdge","DesktopProfile");
        try {
            Guid id;
            if(args.Length==2 && args[0]=="--setup-ready" && Guid.TryParseExact(args[1],"N",out id))
                setupToken=id.ToString("N");
            Application.Run(new Browser(root));
            return 0;
        } catch(Exception error) {
            MessageBox.Show(error.Message,"FoxEdge",MessageBoxButtons.OK,MessageBoxIcon.Error);
            return 1;
        }
#endif
    }

    Button Tool(Control parent, string glyph, string description, Action action) {
        var b = new Button { Text=glyph, AccessibleName=description, FlatStyle=FlatStyle.Flat,
            ForeColor=ink, BackColor=parent.BackColor, Cursor=Cursors.Hand, TabStop=false,
            Font=new Font("Segoe MDL2 Assets",11), UseMnemonic=false };
        b.FlatAppearance.BorderSize=0;
        b.FlatAppearance.MouseOverBackColor=Color.FromArgb(65,60,70);
        b.Click += delegate { if (!IsDisposed) action(); };
        hints.SetToolTip(b,description);
        parent.Controls.Add(b);
        return b;
    }

    Button HistoryButton(bool forward, string description, Action action) {
        // WinForms replaces disabled glyphs with a nearly black system color.
        // Draw the arrow ourselves while keeping the button genuinely disabled.
        var button=Tool(toolbar,"",description,action);
        button.Enabled=false;
        button.Paint+=(sender,e)=>{
            float x=button.ClientSize.Width/2f, y=button.ClientSize.Height/2f;
            float dx=ScalePx(7)*(forward?1:-1);
            var color=button.Enabled?Color.White:Color.FromArgb(171,175,190);
            using(var pen=new Pen(color,Math.Max(1.7f,Math.Abs(dx)*0.23f))){
                var g=e.Graphics;
                g.SmoothingMode=System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                pen.StartCap=pen.EndCap=System.Drawing.Drawing2D.LineCap.Round;
                pen.LineJoin=System.Drawing.Drawing2D.LineJoin.Round;
                g.DrawLine(pen,x-dx,y,x+dx,y);
                g.DrawLines(pen,new[]{new PointF(x+dx*0.2f,y-dx*0.8f),
                    new PointF(x+dx,y),new PointF(x+dx*0.2f,y+dx*0.8f)});
            }
        };
        return button;
    }

    Browser(string dataFolder) {
        profile=dataFolder;
        updates=new Updates(profile,Updates.Latest);
        Text="FoxEdge";
        Font=new Font("Segoe UI",10);
        BackColor=dark;
        Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        StartPosition=FormStartPosition.CenterScreen;
        Size=new Size(1240,820);
        MinimumSize=new Size(600,400);
        AutoScaleMode=AutoScaleMode.None;
        int on=1;
        DwmSetWindowAttribute(Handle,20,ref on,4);
        strip.BackColor=dark;
        toolbar.BackColor=surface;
        track.BackColor=Color.FromArgb(18,17,21);
        body.BackColor=Color.Black;
        Controls.AddRange(new Control[]{body,strip,toolbar});
        var logo=new PictureBox {Image=Icon.ToBitmap(),SizeMode=PictureBoxSizeMode.Zoom};
        strip.Controls.Add(logo);
        plus=Tool(strip,"\uE710","New tab (Ctrl+T)",()=>NewTab(null));
        plus.ForeColor=accent;
        overflow=Tool(strip,"\uE70D","All tabs",ShowTabs);
        minimize=Tool(strip,"\uE921","Minimize",()=>WindowState=FormWindowState.Minimized);
        maximize=Tool(strip,"\uE922","Maximize",()=>WindowState=
            IsZoomed(Handle)?FormWindowState.Normal:FormWindowState.Maximized);
        exit=Tool(strip,"\uE8BB","Close window (Alt+F4)",Close);
        foreach(var control in new[]{minimize,maximize,exit}){
            control.Cursor=Cursors.Default;
            control.Font=new Font("Segoe MDL2 Assets",8);
        }
        exit.FlatAppearance.MouseOverBackColor=Color.FromArgb(196,43,28);
        exit.FlatAppearance.MouseDownBackColor=Color.FromArgb(160,34,23);
        back=HistoryButton(false,"Back (Alt+Left)",()=>{if(Core!=null&&Core.CanGoBack) Core.GoBack();});
        next=HistoryButton(true,"Forward (Alt+Right)",()=>{if(Core!=null&&Core.CanGoForward) Core.GoForward();});
        var reload=Tool(toolbar,"\uE72C","Reload (Ctrl+R)",()=>{if(Core!=null) Core.Reload();});
        var start=Tool(toolbar,"\uE80F","Home (Alt+Home)",()=>Navigate(home));
        var saved=Tool(toolbar,"\uE768","Resume last video (Ctrl+Shift+Y)",()=>NewTab(resume));
        saved.ForeColor=accent;
        var library=Tool(toolbar,"\uE8B7","Import from Chrome and saved items (Ctrl+Shift+I)",ShowImports);
        var gear=Tool(toolbar,"\uE713","Settings (Ctrl+,)",delegate{if(updates.Available==null)ShowSettings();else ShowUpdates();});
        updates.Changed+=delegate{
            bool available=updates.Available!=null;
            gear.ForeColor=available?accent:ink;
            gear.Text=available?"\uE118":"\uE713";
            gear.AccessibleName=available?"Update available. Click for updates, Ctrl+, for settings":"Settings (Ctrl+,)";
            hints.SetToolTip(gear,gear.AccessibleName);
        };
        var downloads=Tool(toolbar,"\uE896","Downloads (Ctrl+J)",Downloads);
        toolbar.Controls.Add(track);
        track.Controls.Add(address);
        address.AccessibleName="Address and Google search";
        address.BorderStyle=BorderStyle.None;
        address.BackColor=track.BackColor;
        address.ForeColor=ink;
        address.Font=new Font("Segoe UI",10.5f);
        address.ShortcutsEnabled=true;
        address.KeyDown += (s,e)=>{
            if(e.KeyCode==Keys.Escape){UpdateBar();if(active!=null)active.Focus();e.SuppressKeyPress=true;}
            if(e.KeyCode==Keys.Enter){
                e.SuppressKeyPress=true;
                if(OnionInput(address.Text)){
                    MessageBox.Show(this,"Open a Tor window with Ctrl+Shift+P, connect, then enter the address there. FoxEdge did not submit this address.","Onion address");
                    return;
                }
                string target=Destination(address.Text);
                if(target==null){address.SelectAll();System.Media.SystemSounds.Beep.Play();return;}
                Navigate(target);
            }
        };
        address.Enter += delegate { address.SelectAll(); };
        var tools=new[]{back,next,reload,start};
        Action layout=delegate {
            int w=ClientSize.Width,h=ClientSize.Height;
            int row=ScalePx(40),bar=ScalePx(52),gap=ScalePx(8);
            strip.SetBounds(0,0,w,row);
            logo.SetBounds(gap,gap,row-2*gap,row-2*gap);
            toolbar.SetBounds(0,row,w,bar);
            for(int i=0;i<tools.Length;i++)tools[i].SetBounds(gap+i*row,gap,row,bar-2*gap);
            library.SetBounds(w-4*row-gap,gap,row,bar-2*gap);
            saved.SetBounds(w-3*row-gap,gap,row,bar-2*gap);
            downloads.SetBounds(w-2*row-gap,gap,row,bar-2*gap);
            gear.SetBounds(w-row-gap,gap,row,bar-2*gap);
            track.SetBounds(2*gap+row*4,gap,Math.Max(24,w-8*row-4*gap),bar-2*gap);
            address.SetBounds(2*gap,(track.Height-address.PreferredHeight)/2,Math.Max(12,track.Width-4*gap),address.PreferredHeight);
            body.SetBounds(0,row+bar,w,Math.Max(1,h-row-bar));
            LayoutTabs();
        };
        Resize+=delegate {if(WindowState!=FormWindowState.Minimized)layout();};
        layout();
#if !SMOKE
        Shown += async delegate {
            try { await Initialize(); if(!IsDisposed){ ConfirmStartup(); StartUpdates(); } }
            catch (Exception e) {
                if(IsDisposed)return;
                MessageBox.Show(this,"FoxEdge could not start. Check that the Microsoft Edge WebView2 Runtime is installed.\n\n"+e.Message,"FoxEdge");
                Close();
            }
        };
#endif
        FormClosed += delegate {updates.Dispose();hints.Dispose();};
    }

    int ScalePx(int value) {return (int)Math.Round(value*Font.Height/17.0);}
    CoreWebView2 Core {get{return active==null||active.IsDisposed?null:active.CoreWebView2;}}

    static bool OnionInput(string text) {
        // Only normalize the privacy check. Never rewrite user input for navigation.
        string probe=text;
        try{
            for(int layer=0;layer<3;layer++){
                probe=System.Text.RegularExpressions.Regex.Replace(
                    probe.Normalize(System.Text.NormalizationForm.FormKC),@"[\p{Cf}\x00-\x1f\x7f]","");
                if(System.Text.RegularExpressions.Regex.IsMatch(probe,@"[.\u3002]onion(?![a-z0-9-])",
                    System.Text.RegularExpressions.RegexOptions.IgnoreCase|System.Text.RegularExpressions.RegexOptions.CultureInvariant))return true;
                if(probe.IndexOf('%')<0)break;
                probe=Uri.UnescapeDataString(probe);
            }
            return false;
        }catch(ArgumentException){return true;}
        catch(UriFormatException){return true;}
    }
    static bool Web(string url) {
        Uri u;
        return Uri.TryCreate(url,UriKind.Absolute,out u) &&
            (u.Scheme=="https" || u.Scheme=="http") && u.UserInfo.Length==0 && !String.IsNullOrEmpty(u.Host) && !OnionInput(u.Host);
    }
    static string Destination(string input) {
        string text=input.Trim();
        if(text.Length==0 || text.Length>8192 || OnionInput(text) || text.Contains("\\") || text.Any(Char.IsControl))return null;
        if(Web(text))return new Uri(text).AbsoluteUri;
        if(text.Contains("://") || (text.Contains("@") && text.Contains(":")))return null;
        Uri target;
        if(!text.Any(Char.IsWhiteSpace) && Uri.TryCreate("https://"+text,UriKind.Absolute,out target)
            && String.IsNullOrEmpty(target.UserInfo) && !OnionInput(target.Host) && (target.Host.Contains(".")||target.Host=="localhost"||target.Host.Contains(":")))
            return target.AbsoluteUri;
        return "https://www.google.com/search?q="+Uri.EscapeDataString(text);
    }
    bool Allowed(string url) {
        return !String.IsNullOrEmpty(url) && (url==home || url==resume || Web(url));
    }
    void Navigate(string url) {
        if(Core==null||!Allowed(url))return;
        active.Focus();
        Core.Navigate(url);
    }
    async Task Initialize() {
        var options=new CoreWebView2EnvironmentOptions {AreBrowserExtensionsEnabled=true};
        env=await CoreWebView2Environment.CreateAsync(null,profile,options);
        if(!IsDisposed)await AddTab(null);
    }
    async void NewTab(string url) {
        if(creating || home==null)return;
        try {await AddTab(url);}
        catch(Exception e){if(!IsDisposed) MessageBox.Show(this,e.Message,"Could not open tab");}
    }
    async Task AddTab(string url) {
        creating=true;
        var view=new WebView2 {Dock=DockStyle.Fill,DefaultBackgroundColor=Color.Black,Visible=false};
        body.Controls.Add(view);
        try {
            await view.EnsureCoreWebView2Async(env);
            if(IsDisposed)return;
            var c=view.CoreWebView2;
            c.Settings.AreHostObjectsAllowed=false;
            c.Settings.IsWebMessageEnabled=false;
            c.Settings.IsPasswordAutosaveEnabled=false;
            c.Settings.IsGeneralAutofillEnabled=false;
            c.Settings.IsReputationCheckingRequired=true;
            if(home==null){
                c.Profile.PreferredTrackingPreventionLevel=CoreWebView2TrackingPreventionLevel.Strict;
                c.Profile.PreferredColorScheme=CoreWebView2PreferredColorScheme.Dark;
                var ext=(await c.Profile.GetBrowserExtensionsAsync()).FirstOrDefault(x=>x.Name=="FoxEdge Desktop");
                if(ext==null)ext=await c.Profile.AddBrowserExtensionAsync(pages);
                if(!ext.IsEnabled)throw new InvalidOperationException("FoxEdge pages are disabled.");
                home="chrome-extension://"+ext.Id+"/index.html";
                resume="chrome-extension://"+ext.Id+"/popup.html";
            }
            if(IsDisposed)return;
            c.NavigationStarting+=(s,e)=>{if(!Allowed(e.Uri))e.Cancel=true;};
            c.LaunchingExternalUriScheme+=(s,e)=>{e.Cancel=true;};
            c.NewWindowRequested+=(s,e)=>{
                e.Handled=true;
                var target=e.Uri;
                if(e.IsUserInitiated&&Web(target)) BeginInvoke(new Action(()=>NewTab(target)));
            };
            c.SourceChanged+=delegate {if(active==view)UpdateBar();};
            c.HistoryChanged+=delegate {if(active==view)UpdateHistory();};
            c.DocumentTitleChanged+=delegate { UpdateTitles(); };
            view.KeyDown+=(s,e)=>{
                // Leave the native input callback before switching or disposing a WebView.
                var key=e.KeyData;
                if (!BrowserKey(key))return;
                e.Handled=true;
                BeginInvoke(new Action(()=>{if(active==view&&!IsDisposed)Shortcut(key);}));
            };
#if SMOKE
            MockNetwork(c);
#endif
            tabs.Add(view);
            var chip=Tool(strip,"","Tab",()=>SelectTab(view));
            chip.Tag=view;
            chip.Font=new Font("Segoe UI",9.5f);
            chip.TextAlign=ContentAlignment.MiddleLeft;
            chip.AutoEllipsis=true;
            chip.MouseUp+=(s,e)=>{if(e.Button==MouseButtons.Middle)CloseTab(view);};
            var close=Tool(strip,"\uE711","Close tab",()=>CloseTab(view));
            close.Tag=view;
            close.Font=new Font("Segoe MDL2 Assets",8);
            SelectTab(view);
            Navigate(url??home);
        } catch {
            if(!tabs.Contains(view))view.Dispose();
            throw;
        } finally {creating=false;}
    }
    void UpdateHistory(){
        back.Enabled=Core!=null&&Core.CanGoBack;
        next.Enabled=Core!=null&&Core.CanGoForward;
    }
    void UpdateBar(){
        if(Core==null)return;
        var url=Core.Source;
        address.Text=url==home?"":url==resume?"FoxEdge Resume":url;
        address.SelectionStart=0;
        address.ScrollToCaret();
        UpdateHistory();
        UpdateTitles();
    }
    string Caption(WebView2 v) {
        var c=v.CoreWebView2;
        if(c.Source==home || String.IsNullOrWhiteSpace(c.DocumentTitle))return "New tab";
        return c.DocumentTitle;
    }
    void UpdateTitles(){
        if(Core==null)return;
        Text=Caption(active)+"  |  FoxEdge";
        foreach(Button b in strip.Controls.OfType<Button>().Where(b=>b.AccessibleName=="Tab")){
            var view=(WebView2)b.Tag;
            b.Text="  "+Caption(view);
            hints.SetToolTip(b,Caption(view));
        }
    }
    void ShowTabs() {
        var menu=new ContextMenuStrip {ShowImageMargin=false,BackColor=surface,ForeColor=ink};
        foreach(var view in tabs){
            var item=new ToolStripMenuItem(Caption(view).Replace("&","&&"));
            item.Click+=delegate{SelectTab(view);};
            menu.Items.Add(item);
        }
        menu.Closed+=delegate{menu.Dispose();};
        menu.Show(overflow, new Point(0,overflow.Height),ToolStripDropDownDirection.BelowLeft);
    }
    void LayoutTabs(){
        bool zoomed=IsZoomed(Handle);
        int top=zoomed?0:ScalePx(5), button=ScalePx(45), end=strip.Width-3*button;
        minimize.SetBounds(end,top,button,strip.Height-top);
        maximize.SetBounds(end+button,top,button,strip.Height-top);
        exit.SetBounds(end+2*button,top,button,strip.Height-top);
        maximize.Text=zoomed?"\uE923":"\uE922";
        maximize.AccessibleName=zoomed?"Restore down":"Maximize";
        hints.SetToolTip(maximize,maximize.AccessibleName);
        // Reserve a draggable gap even when the tab list overflows.
        int x=ScalePx(41),available=Math.Max(80,end-x-ScalePx(120));
        int capacity=Math.Max(1,available/ScalePx(102));
        overflow.Visible=tabs.Count>capacity;
        overflow.SetBounds(end-ScalePx(40),top,ScalePx(36),strip.Height-top);
        int start=Math.Max(0,tabs.IndexOf(active)-capacity+1);
        int width=Math.Min(ScalePx(206),available/Math.Max(1,Math.Min(capacity,tabs.Count)));
        int right=x;
        foreach(var b in strip.Controls.OfType<Button>().Where(b=>b.Tag is WebView2)){
            int index=tabs.IndexOf((WebView2)b.Tag)-start;
            b.Visible=index>=0&&index<capacity;
            if(!b.Visible)continue;
            int left=x+width*index,close=ScalePx(31);
            b.BackColor=b.Tag==active?surface:dark;
            b.ForeColor=b.Tag==active?ink:Color.FromArgb(184,178,193);
            if(b.AccessibleName=="Tab")b.SetBounds(left,top,width-close,strip.Height-top);
            else b.SetBounds(left+width-close,top,close-2,strip.Height-top);
            right=Math.Max(right,left+width);
        }
        plus.SetBounds(right,top,ScalePx(37),strip.Height-top);
    }
    void SelectTab(WebView2 view) {
        if(!tabs.Contains(view))return;
        if(active!=null&&active!=view)active.Visible=false;
        active=view;
        active.Visible=true;
        active.BringToFront();
        active.Focus();
        LayoutTabs();
        UpdateBar();
    }
    void CloseTab(WebView2 view){
        int i=tabs.IndexOf(view);
        if(i<0)return;
        if(tabs.Count==1){Close();return;}
        tabs.RemoveAt(i);
        foreach(var control in strip.Controls.OfType<Button>().Where(b=>b.Tag==view).ToArray())control.Dispose();
        if(active==view){active=null;SelectTab(tabs[Math.Min(i,tabs.Count-1)]);}
        view.Dispose();
        LayoutTabs();
    }
    PrivacySettings.Flags PrivacyFlags(){
        var c=Core;
        return new PrivacySettings.Flags {
            Strict=c.Profile.PreferredTrackingPreventionLevel==CoreWebView2TrackingPreventionLevel.Strict,
            Reputation=c.Settings.IsReputationCheckingRequired,
            Autosave=c.Settings.IsPasswordAutosaveEnabled,
            Autofill=c.Settings.IsGeneralAutofillEnabled
        };
    }
    void NewTorWindow(){
        using(var tor=new TorWindow(Path.GetDirectoryName(profile)))tor.ShowDialog(this);
    }
    void StartUpdates(){
        UpdatePackage.CleanOld(updates.UpdateRoot);
        if(!updates.NeedsChoice){updates.Start();return;}
        var answer=MessageBox.Show(this,
            "Check for FoxEdge updates at startup and every 30 minutes while open?\r\n\r\nChecks contact GitHub through your normal connection, even with a Tor window open. GitHub sees your IP. You decide when to install. Change this anytime in Settings > Updates.",
            "FoxEdge updates",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button1);
        try{updates.SetAutomatic(answer==DialogResult.Yes);}
        catch(Exception){MessageBox.Show(this,"Could not save your choice. Check Settings > Updates.","FoxEdge");}
    }
    void ShowUpdates(){
        using(var window=new UpdateWindow(updates)){
            if(window.ShowDialog(this)==DialogResult.OK)Close();
        }
    }
    void ShowSettings(){
        if(Core==null)return;
        using(var dialog=new PrivacySettings(profile,PrivacyFlags)){
            if(updates.Available!=null)dialog.ShowUpdateNotice();
            var choice=dialog.ShowDialog(this);
            if(choice==DialogResult.Retry)NewTorWindow();
            if(choice==DialogResult.Yes)ShowUpdates();
        }
    }
    void ShowImports(){
        if(Core==null)return;
        try {
            string file=Path.Combine(profile,"ChromeImports.dpapi");
            Directory.CreateDirectory(profile);
            using(var lease=new FileStream(file+".lock",FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None))
            using(var dialog=new ImportWindow(file,ChromeImport.Load(file))){
                if(dialog.ShowDialog(this)==DialogResult.OK && Web(dialog.Destination))NewTab(dialog.Destination);
            }
        } catch(Exception) {
            MessageBox.Show(this,"Could not open saved items. Close any other import window and check your Windows account. Existing data was left in place.","FoxEdge");
        }
    }
    void Downloads(){
        if(Core==null)return;
        if(Core.IsDefaultDownloadDialogOpen)Core.CloseDefaultDownloadDialog();
        else Core.OpenDefaultDownloadDialog();
    }
    static bool BrowserKey(Keys key) {
        switch(key) {
            case Keys.Control|Keys.T: case Keys.Control|Keys.W: case Keys.Control|Keys.L:
            case Keys.Control|Keys.R: case Keys.F5: case Keys.Control|Keys.J:
            case Keys.Alt|Keys.Left: case Keys.Alt|Keys.Right: case Keys.Alt|Keys.Home:
            case Keys.Control|Keys.Shift|Keys.P:
            case Keys.Control|Keys.Oemcomma:
            case Keys.Control|Keys.Shift|Keys.I:
            case Keys.Control|Keys.Shift|Keys.Y: case Keys.Control|Keys.Tab:
            case Keys.Control|Keys.Shift|Keys.Tab: return true;
            default:return false;
        }
    }
    bool Shortcut(Keys k){
        if(Core==null)return false;
        switch(k){
            case Keys.Control|Keys.T: NewTab(null);break;
            case Keys.Control|Keys.W: CloseTab(active);break;
            case Keys.Control|Keys.L: address.Focus();address.SelectAll();break;
            case Keys.Control|Keys.R: case Keys.F5: Core.Reload();break;
            case Keys.Control|Keys.J: Downloads();break;
            case Keys.Alt|Keys.Left: if(Core.CanGoBack)Core.GoBack();break;
            case Keys.Alt|Keys.Right: if(Core.CanGoForward)Core.GoForward();break;
            case Keys.Alt|Keys.Home: Navigate(home);break;
            case Keys.Control|Keys.Shift|Keys.P: NewTorWindow();break;
            case Keys.Control|Keys.Oemcomma: ShowSettings();break;
            case Keys.Control|Keys.Shift|Keys.I: ShowImports();break;
            case Keys.Control|Keys.Shift|Keys.Y: NewTab(resume);break;
            case Keys.Control|Keys.Tab:
            case Keys.Control|Keys.Shift|Keys.Tab:
                SelectTab(tabs[(tabs.IndexOf(active)+((k&Keys.Shift)!=0?-1:1)+tabs.Count)%tabs.Count]);break;
            default:return false;
        }
        return true;
    }
    protected override bool ProcessCmdKey(ref Message msg, Keys keyData) {
        return Shortcut(keyData)||base.ProcessCmdKey(ref msg,keyData);
    }
}
